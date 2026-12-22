//! Hardened in-process `boa_engine` worker thread runtime and shared `BoaContextEngine`.

use std::cell::RefCell;
use std::fmt;
use std::sync::Arc;
use std::sync::Mutex;
#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use boa_engine::object::ObjectInitializer;
use boa_engine::property::{Attribute, PropertyDescriptor};
use boa_engine::{
    Context, JsArgs, JsNativeError, JsResult, JsString, JsValue, NativeFunction, Source, js_string,
};

use super::webauthn_bridge::{
    JsWebAuthnHost, build_navigator_credentials, register_public_key_credential_global,
    set_active_webauthn_host, set_active_webauthn_origin,
};
use super::{JsExecutionLimits, JsPageContext, JsRuntime, validate_script};
use crate::backend::{DomMutation, EngineError, MutationJournal};
use crate::semantic::NodeId;

const WORKER_CHANNEL_BOUND: usize = 16;
const WORKER_THREAD_STACK_SIZE_BYTES: usize = 8 * 1024 * 1024;
const DROP_JOIN_GRACE_TIMEOUT: Duration = Duration::from_millis(1_000);

struct PendingMutationQueue {
    entries: Vec<DomMutation>,
    total_bytes: usize,
    max_entries: usize,
    max_bytes: usize,
}

impl PendingMutationQueue {
    const fn new() -> Self {
        Self {
            entries: Vec::new(),
            total_bytes: 0,
            max_entries: JsExecutionLimits::DEFAULT_MAX_PENDING_MUTATIONS,
            max_bytes: JsExecutionLimits::DEFAULT_MAX_PENDING_MUTATION_BYTES,
        }
    }

    fn reset_with_limits(&mut self, max_entries: usize, max_bytes: usize) {
        self.entries.clear();
        self.total_bytes = 0;
        self.max_entries = max_entries;
        self.max_bytes = max_bytes;
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.total_bytes = 0;
    }

    fn take_entries(&mut self) -> Vec<DomMutation> {
        self.total_bytes = 0;
        std::mem::take(&mut self.entries)
    }

    fn try_push(&mut self, mutation: DomMutation, payload_bytes: usize) -> JsResult<()> {
        if self.entries.len().saturating_add(1) > self.max_entries {
            return Err(JsNativeError::range()
                .with_message(format!(
                    "pending DOM mutation count exceeds limit of {}",
                    self.max_entries
                ))
                .into());
        }
        let next_bytes = self.total_bytes.saturating_add(payload_bytes);
        if next_bytes > self.max_bytes {
            return Err(JsNativeError::range()
                .with_message(format!(
                    "pending DOM mutation byte budget exceeds limit of {} bytes",
                    self.max_bytes
                ))
                .into());
        }
        self.total_bytes = next_bytes;
        self.entries.push(mutation);
        Ok(())
    }
}

thread_local! {
    static PENDING_MUTATIONS: RefCell<PendingMutationQueue> =
        const { RefCell::new(PendingMutationQueue::new()) };
}

fn host_set_text(_this: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let node_id = args.get_or_undefined(0).to_u32(ctx)?;
    let text = args
        .get_or_undefined(1)
        .to_string(ctx)?
        .to_std_string_escaped();
    let payload_bytes = text.len();
    PENDING_MUTATIONS.with(|queue| {
        queue.borrow_mut().try_push(
            DomMutation::SetText {
                node_id: NodeId(u64::from(node_id)),
                text,
            },
            payload_bytes,
        )
    })?;
    Ok(JsValue::undefined())
}

fn host_set_attribute(_this: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let node_id = args.get_or_undefined(0).to_u32(ctx)?;
    let name = args
        .get_or_undefined(1)
        .to_string(ctx)?
        .to_std_string_escaped();
    let raw_val = args.get_or_undefined(2);
    let value = if raw_val.is_null_or_undefined() {
        None
    } else {
        Some(raw_val.to_string(ctx)?.to_std_string_escaped())
    };
    let payload_bytes = name
        .len()
        .saturating_add(value.as_ref().map_or(0, String::len));
    PENDING_MUTATIONS.with(|queue| {
        queue.borrow_mut().try_push(
            DomMutation::SetAttribute {
                node_id: NodeId(u64::from(node_id)),
                name,
                value,
            },
            payload_bytes,
        )
    })?;
    Ok(JsValue::undefined())
}

fn apply_runtime_limits(context: &mut Context, limits: JsExecutionLimits) {
    let runtime_limits = context.runtime_limits_mut();
    runtime_limits.set_loop_iteration_limit(limits.loop_iteration_limit);
    runtime_limits.set_recursion_limit(limits.recursion_limit);
    runtime_limits.set_stack_size_limit(limits.stack_size_limit);
    runtime_limits.set_backtrace_limit(limits.backtrace_limit);
}

fn register_location_global(context: &mut Context, url: &str) -> Result<(), EngineError> {
    let location = ObjectInitializer::new(context)
        .property(js_string!("href"), JsString::from(url), Attribute::all())
        .build();
    context
        .register_global_property(js_string!("location"), location, Attribute::all())
        .map_err(|e| EngineError::ScriptError(format!("bootstrap failed: {e}")))?;
    Ok(())
}

fn register_document_global(
    context: &mut Context,
    url: &str,
    title: &str,
) -> Result<(), EngineError> {
    let document = ObjectInitializer::new(context)
        .property(js_string!("title"), JsString::from(title), Attribute::all())
        .property(js_string!("URL"), JsString::from(url), Attribute::all())
        .function(
            NativeFunction::from_fn_ptr(host_set_text),
            js_string!("setText"),
            2,
        )
        .function(
            NativeFunction::from_fn_ptr(host_set_attribute),
            js_string!("setAttribute"),
            3,
        )
        .build();
    context
        .register_global_property(js_string!("document"), document, Attribute::all())
        .map_err(|e| EngineError::ScriptError(format!("bootstrap failed: {e}")))?;
    Ok(())
}

fn register_navigator_global(
    context: &mut Context,
    global_privacy_control: bool,
    send_do_not_track: bool,
) -> Result<(), EngineError> {
    let readonly_prop = Attribute::READONLY | Attribute::ENUMERABLE;
    let dnt_value = if send_do_not_track {
        JsValue::from(js_string!("1"))
    } else {
        JsValue::null()
    };
    let credentials = build_navigator_credentials(context);
    let navigator = ObjectInitializer::new(context)
        .property(
            js_string!("globalPrivacyControl"),
            JsValue::from(global_privacy_control),
            readonly_prop,
        )
        .property(js_string!("doNotTrack"), dnt_value, readonly_prop)
        .property(
            js_string!("credentials"),
            JsValue::from(credentials),
            readonly_prop,
        )
        .build();
    let desc = PropertyDescriptor::builder()
        .value(navigator)
        .writable(false)
        .enumerable(true)
        .configurable(true)
        .build();
    context
        .global_object()
        .define_property_or_throw(js_string!("navigator"), desc, context)
        .map_err(|e| EngineError::ScriptError(format!("bootstrap failed: {e}")))?;
    Ok(())
}

fn init_context(limits: JsExecutionLimits) -> Result<Context, EngineError> {
    let mut context = Context::default();
    apply_runtime_limits(&mut context, limits);
    register_location_global(&mut context, "")?;
    register_document_global(&mut context, "", "")?;
    register_navigator_global(&mut context, true, false)?;
    register_public_key_credential_global(&mut context)?;
    super::web_apis::register_web_api_globals(&mut context, limits)?;
    Ok(context)
}

fn sync_page_globals(
    context: &mut Context,
    page: &JsPageContext,
    last_page: &mut Option<JsPageContext>,
) -> Result<(), EngineError> {
    if last_page.as_ref() == Some(page) {
        return Ok(());
    }

    let global = context.global_object();
    let location_val = global
        .get(js_string!("location"), context)
        .map_err(|e| EngineError::ScriptError(format!("bootstrap failed: {e}")))?;
    if let Some(location_obj) = location_val.as_object() {
        location_obj
            .set(
                js_string!("href"),
                JsValue::from(JsString::from(page.url.as_str())),
                false,
                context,
            )
            .map_err(|e| EngineError::ScriptError(format!("bootstrap failed: {e}")))?;
    } else {
        register_location_global(context, &page.url)?;
    }

    let document_val = global
        .get(js_string!("document"), context)
        .map_err(|e| EngineError::ScriptError(format!("bootstrap failed: {e}")))?;
    if let Some(document_obj) = document_val.as_object() {
        document_obj
            .set(
                js_string!("title"),
                JsValue::from(JsString::from(page.title.as_str())),
                false,
                context,
            )
            .map_err(|e| EngineError::ScriptError(format!("bootstrap failed: {e}")))?;
        document_obj
            .set(
                js_string!("URL"),
                JsValue::from(JsString::from(page.url.as_str())),
                false,
                context,
            )
            .map_err(|e| EngineError::ScriptError(format!("bootstrap failed: {e}")))?;
    } else {
        register_document_global(context, &page.url, &page.title)?;
    }

    register_navigator_global(context, page.global_privacy_control, page.send_do_not_track)?;
    set_active_webauthn_origin(&page.url);

    *last_page = Some(page.clone());
    Ok(())
}

fn eval_in_context(
    context: &mut Context,
    limits: JsExecutionLimits,
    script: &str,
    page: &JsPageContext,
    last_page: &mut Option<JsPageContext>,
) -> Result<(String, Vec<DomMutation>), EngineError> {
    PENDING_MUTATIONS.with(|queue| {
        queue.borrow_mut().reset_with_limits(
            limits.max_pending_mutations,
            limits.max_pending_mutation_bytes,
        );
    });

    sync_page_globals(context, page, last_page)?;

    let eval_result = context
        .eval(Source::from_bytes(script.as_bytes()))
        .and_then(|value| {
            let _ = context.run_jobs();
            value.to_string(context)
        });

    match eval_result {
        Ok(js_str) => {
            if js_str.len() > limits.max_output_bytes {
                PENDING_MUTATIONS.with(|queue| queue.borrow_mut().clear());
                return Err(EngineError::ScriptError(format!(
                    "script output exceeds maximum allowed size of {} bytes",
                    limits.max_output_bytes
                )));
            }
            let output = js_str.to_std_string_escaped();
            if output.len() > limits.max_output_bytes {
                PENDING_MUTATIONS.with(|queue| queue.borrow_mut().clear());
                return Err(EngineError::ScriptError(format!(
                    "script output exceeds maximum allowed size of {} bytes (got {} bytes)",
                    limits.max_output_bytes,
                    output.len()
                )));
            }
            let mutations = PENDING_MUTATIONS.with(|queue| queue.borrow_mut().take_entries());
            Ok((output, mutations))
        }
        Err(err) => {
            PENDING_MUTATIONS.with(|queue| queue.borrow_mut().clear());
            Err(EngineError::ScriptError(err.to_string()))
        }
    }
}

/// Single-threaded `boa_engine` realm shared by both [`BoaJsRuntime`] and the subprocess worker.
pub(super) struct BoaContextEngine {
    limits: JsExecutionLimits,
    context: Context,
    last_page: Option<JsPageContext>,
    webauthn_host: Option<Arc<dyn JsWebAuthnHost>>,
}

impl BoaContextEngine {
    pub(super) fn new(limits: JsExecutionLimits) -> Result<Self, EngineError> {
        Self::with_webauthn_host(limits, None)
    }

    pub(super) fn with_webauthn_host(
        limits: JsExecutionLimits,
        webauthn_host: Option<Arc<dyn JsWebAuthnHost>>,
    ) -> Result<Self, EngineError> {
        let clamped = limits.clamped();
        set_active_webauthn_host(webauthn_host.clone());
        let context = init_context(clamped)?;
        Ok(Self {
            limits: clamped,
            context,
            last_page: None,
            webauthn_host,
        })
    }

    pub(super) const fn limits(&self) -> JsExecutionLimits {
        self.limits
    }

    pub(super) fn eval(
        &mut self,
        script: &str,
        page: &JsPageContext,
    ) -> Result<String, EngineError> {
        validate_script(script, self.limits)?;
        set_active_webauthn_host(self.webauthn_host.clone());
        eval_in_context(
            &mut self.context,
            self.limits,
            script,
            page,
            &mut self.last_page,
        )
        .map(|(out, _)| out)
    }

    pub(super) fn eval_with_mutations(
        &mut self,
        script: &str,
        page: &JsPageContext,
    ) -> Result<(String, Vec<DomMutation>), EngineError> {
        validate_script(script, self.limits)?;
        set_active_webauthn_host(self.webauthn_host.clone());
        eval_in_context(
            &mut self.context,
            self.limits,
            script,
            page,
            &mut self.last_page,
        )
    }

    pub(super) fn reset(&mut self) -> Result<(), EngineError> {
        PENDING_MUTATIONS.with(|queue| queue.borrow_mut().clear());
        set_active_webauthn_host(self.webauthn_host.clone());
        set_active_webauthn_origin("");
        let fresh = init_context(self.limits)?;
        self.context = fresh;
        self.last_page = None;
        Ok(())
    }
}

enum WorkerCommand {
    Eval {
        script: String,
        page: JsPageContext,
        reply: SyncSender<Result<String, EngineError>>,
    },
    EvalWithJournal {
        script: String,
        page: JsPageContext,
        reply: SyncSender<Result<(String, Vec<DomMutation>), EngineError>>,
    },
    Reset {
        reply: SyncSender<Result<(), EngineError>>,
    },
}

struct WorkerDoneGuard {
    done_tx: SyncSender<()>,
    #[cfg(test)]
    alive: Arc<AtomicBool>,
}

impl Drop for WorkerDoneGuard {
    fn drop(&mut self) {
        #[cfg(test)]
        self.alive.store(false, Ordering::SeqCst);
        let _ = self.done_tx.try_send(());
    }
}

struct WorkerHandle {
    tx: SyncSender<WorkerCommand>,
    done_rx: mpsc::Receiver<()>,
    join_handle: JoinHandle<()>,
    stalled: bool,
}

fn spawn_worker(
    limits: JsExecutionLimits,
    webauthn_host: Option<Arc<dyn JsWebAuthnHost>>,
    #[cfg(test)] worker_alive: Arc<AtomicBool>,
) -> Option<WorkerHandle> {
    let (tx, rx) = mpsc::sync_channel::<WorkerCommand>(WORKER_CHANNEL_BOUND);
    let (done_tx, done_rx) = mpsc::sync_channel::<()>(1);

    let spawned = thread::Builder::new()
        .name("boa-js-worker".to_owned())
        .stack_size(WORKER_THREAD_STACK_SIZE_BYTES)
        .spawn(move || {
            let _guard = WorkerDoneGuard {
                done_tx,
                #[cfg(test)]
                alive: worker_alive,
            };

            let mut engine = match BoaContextEngine::with_webauthn_host(limits, webauthn_host) {
                Ok(eng) => eng,
                Err(_) => return,
            };

            while let Ok(cmd) = rx.recv() {
                match cmd {
                    WorkerCommand::Eval {
                        script,
                        page,
                        reply,
                    } => {
                        let res = engine.eval(&script, &page);
                        let _ = reply.send(res);
                    }
                    WorkerCommand::EvalWithJournal {
                        script,
                        page,
                        reply,
                    } => {
                        let res = engine.eval_with_mutations(&script, &page);
                        let _ = reply.send(res);
                    }
                    WorkerCommand::Reset { reply } => {
                        let res = engine.reset();
                        let _ = reply.send(res);
                    }
                }
            }
        });

    match spawned {
        Ok(join_handle) => Some(WorkerHandle {
            tx,
            done_rx,
            join_handle,
            stalled: false,
        }),
        Err(_) => None,
    }
}

/// Pure-Rust in-process ECMAScript runtime powered by `boa_engine`.
///
/// Owns a dedicated background worker thread hosting a persistent `boa_engine::Context`
/// so JavaScript globals, variables, and closures persist across consecutive evaluations
/// within the same document and are cleanly reset on navigation via [`JsRuntime::reset`].
///
/// Enforces wall-clock deadlines via `recv_timeout`, bounded DOM mutation queues, and
/// non-blocking `Drop` when a worker thread has stalled. Serves as the automatic fallback
/// on mobile targets (`Android`/`iOS`) and environments without a subprocess worker binary.
pub struct BoaJsRuntime {
    limits: JsExecutionLimits,
    webauthn_host: Option<Arc<dyn JsWebAuthnHost>>,
    worker: Mutex<Option<WorkerHandle>>,
    #[cfg(test)]
    worker_alive: Arc<AtomicBool>,
}

impl fmt::Debug for BoaJsRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let active = self
            .worker
            .lock()
            .map(|guard| guard.is_some())
            .unwrap_or(false);
        f.debug_struct("BoaJsRuntime")
            .field("limits", &self.limits)
            .field("worker_active", &active)
            .finish()
    }
}

impl Default for BoaJsRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl BoaJsRuntime {
    /// Creates a new Pure-Rust [`BoaJsRuntime`] configured with safe default [`JsExecutionLimits`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(JsExecutionLimits::default())
    }

    /// Creates a new Pure-Rust [`BoaJsRuntime`] with custom [`JsExecutionLimits`].
    ///
    /// The background `"boa-js-worker"` OS thread and `boa_engine::Context` are initialized lazily
    /// on the first [`JsRuntime::eval`] or [`JsRuntime::eval_with_journal`] call so idle tabs
    /// consume zero extra OS threads or JavaScript heap memory.
    #[must_use]
    pub fn with_limits(limits: JsExecutionLimits) -> Self {
        let clamped = limits.clamped();
        Self {
            limits: clamped,
            webauthn_host: None,
            worker: Mutex::new(None),
            #[cfg(test)]
            worker_alive: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Attaches an optional host-side [`JsWebAuthnHost`] callback to service
    /// `navigator.credentials` and `PublicKeyCredential` calls.
    #[must_use]
    pub fn with_webauthn_host(mut self, host: Arc<dyn JsWebAuthnHost>) -> Self {
        self.webauthn_host = Some(host);
        self
    }

    /// Returns `true` when the lazily spawned `"boa-js-worker"` thread is currently active.
    #[must_use]
    pub fn is_worker_running(&self) -> bool {
        self.worker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }

    /// Returns the active [`JsExecutionLimits`] enforced by this runtime.
    #[must_use]
    pub const fn limits(&self) -> JsExecutionLimits {
        self.limits
    }

    #[cfg(test)]
    pub(super) fn worker_alive_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.worker_alive)
    }

    fn send_command(&self, cmd: WorkerCommand) -> Result<(), EngineError> {
        let mut guard = self
            .worker
            .lock()
            .map_err(|_| EngineError::ScriptError("JavaScript worker mutex poisoned".to_owned()))?;

        if guard.is_none() {
            #[cfg(test)]
            self.worker_alive.store(true, Ordering::SeqCst);
            let handle = spawn_worker(
                self.limits,
                self.webauthn_host.clone(),
                #[cfg(test)]
                Arc::clone(&self.worker_alive),
            );
            #[cfg(test)]
            if handle.is_none() {
                self.worker_alive.store(false, Ordering::SeqCst);
            }
            *guard = handle;
        }

        let Some(worker) = guard.as_ref() else {
            return Err(EngineError::ScriptError(
                "JavaScript worker thread is not running".to_owned(),
            ));
        };

        if worker.tx.send(cmd).is_err() {
            *guard = None;
            return Err(EngineError::ScriptError(
                "JavaScript worker thread disconnected".to_owned(),
            ));
        }

        Ok(())
    }

    fn detach_stalled_worker(&self) {
        if let Ok(mut guard) = self.worker.lock()
            && let Some(mut worker) = guard.take()
        {
            worker.stalled = true;
            // Drop `worker.tx` and `worker.join_handle` without joining so a hung thread never blocks.
            drop(worker);
        }
    }

    fn await_reply<T>(&self, reply_rx: &mpsc::Receiver<T>) -> Result<T, EngineError> {
        let timeout = Duration::from_millis(self.limits.execution_timeout_ms);
        match reply_rx.recv_timeout(timeout) {
            Ok(res) => Ok(res),
            Err(RecvTimeoutError::Timeout) => {
                self.detach_stalled_worker();
                Err(EngineError::ScriptError(format!(
                    "JavaScript execution timed out after {} ms",
                    self.limits.execution_timeout_ms
                )))
            }
            Err(RecvTimeoutError::Disconnected) => {
                self.detach_stalled_worker();
                Err(EngineError::ScriptError(
                    "JavaScript worker thread disconnected".to_owned(),
                ))
            }
        }
    }
}

impl Drop for BoaJsRuntime {
    fn drop(&mut self) {
        let mut guard = self
            .worker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(worker) = guard.take() {
            let WorkerHandle {
                tx,
                done_rx,
                join_handle,
                stalled,
            } = worker;
            // Drop the command sender first so a healthy worker exits its `rx.recv()` loop.
            drop(tx);
            if !stalled && done_rx.recv_timeout(DROP_JOIN_GRACE_TIMEOUT).is_ok() {
                let _ = join_handle.join();
            }
            // If the worker is stalled or did not exit within the grace window, detach cleanly.
        }
    }
}

impl JsRuntime for BoaJsRuntime {
    fn eval(&mut self, script: &str, page: &JsPageContext) -> Result<String, EngineError> {
        validate_script(script, self.limits)?;

        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.send_command(WorkerCommand::Eval {
            script: script.to_owned(),
            page: page.clone(),
            reply: reply_tx,
        })?;

        self.await_reply(&reply_rx)?
    }

    fn eval_with_journal(
        &mut self,
        script: &str,
        page: &JsPageContext,
        journal: &mut dyn MutationJournal,
    ) -> Result<String, EngineError> {
        validate_script(script, self.limits)?;

        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.send_command(WorkerCommand::EvalWithJournal {
            script: script.to_owned(),
            page: page.clone(),
            reply: reply_tx,
        })?;

        let (output, mutations) = self.await_reply(&reply_rx)??;

        for mutation in mutations {
            journal.record(mutation);
        }

        Ok(output)
    }

    fn reset(&mut self) {
        if !self.is_worker_running() {
            return;
        }
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        if self
            .send_command(WorkerCommand::Reset { reply: reply_tx })
            .is_ok()
        {
            let _ = self.await_reply(&reply_rx);
        }
    }
}
