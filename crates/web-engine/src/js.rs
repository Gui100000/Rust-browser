#![forbid(unsafe_code)]
//! Modular Pure-Rust JavaScript execution runtime backed by `boa_engine`.
//!
//! When the `js` feature is disabled (e.g. minimal mobile builds), [`DisabledJsRuntime`]
//! reports a clean [`EngineError::ScriptError`] without pulling in `boa_engine`.

use crate::backend::{EngineError, MutationJournal};

/// Deterministic execution limits enforced by [`JsRuntime`] implementations such as
/// `BoaJsRuntime`.
///
/// This type is always available regardless of whether the `js` Cargo feature is enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsExecutionLimits {
    /// Maximum number of loop iterations allowed before aborting execution.
    pub loop_iteration_limit: u64,
    /// Maximum function call recursion depth allowed before aborting execution.
    pub recursion_limit: usize,
    /// Maximum VM value stack size allowed before aborting execution.
    pub stack_size_limit: usize,
    /// Maximum number of stack frames recorded in an exception backtrace.
    pub backtrace_limit: usize,
    /// Maximum allowed script length in UTF-8 bytes before parsing.
    pub max_script_bytes: usize,
}

impl JsExecutionLimits {
    /// Safe default maximum loop iterations (`100_000`).
    pub const DEFAULT_LOOP_ITERATION_LIMIT: u64 = 100_000;
    /// Safe default maximum recursion depth (`256`).
    pub const DEFAULT_RECURSION_LIMIT: usize = 256;
    /// Safe default maximum VM stack size (`4_096`).
    pub const DEFAULT_STACK_SIZE_LIMIT: usize = 4_096;
    /// Safe default maximum exception backtrace frames (`32`).
    pub const DEFAULT_BACKTRACE_LIMIT: usize = 32;
    /// Safe default maximum script length in bytes (`256 KiB`).
    pub const DEFAULT_MAX_SCRIPT_BYTES: usize = 256 * 1024;
}

impl Default for JsExecutionLimits {
    fn default() -> Self {
        Self {
            loop_iteration_limit: Self::DEFAULT_LOOP_ITERATION_LIMIT,
            recursion_limit: Self::DEFAULT_RECURSION_LIMIT,
            stack_size_limit: Self::DEFAULT_STACK_SIZE_LIMIT,
            backtrace_limit: Self::DEFAULT_BACKTRACE_LIMIT,
            max_script_bytes: Self::DEFAULT_MAX_SCRIPT_BYTES,
        }
    }
}

/// Page metadata exposed to the JavaScript execution context.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JsPageContext {
    /// Active document URL exposed via `location.href` and `document.URL`.
    pub url: String,
    /// Active document title exposed via `document.title`.
    pub title: String,
}

/// Modular JavaScript execution trait behind [`crate::WebEngineBackend`].
pub trait JsRuntime: Send + Sync {
    /// Evaluates a JavaScript snippet within the given page context and returns a stringified result.
    fn eval(&mut self, script: &str, page: &JsPageContext) -> Result<String, EngineError>;

    /// Evaluates a JavaScript snippet and records any host-bound DOM mutations into `journal`.
    fn eval_with_journal(
        &mut self,
        script: &str,
        page: &JsPageContext,
        _journal: &mut dyn MutationJournal,
    ) -> Result<String, EngineError> {
        self.eval(script, page)
    }

    /// Resets the JavaScript execution realm to a clean state (e.g. on page navigation).
    fn reset(&mut self) {}
}

#[cfg(feature = "js")]
mod boa_worker {
    use std::cell::RefCell;
    use std::fmt;
    #[cfg(test)]
    use std::sync::Arc;
    #[cfg(test)]
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{self, SyncSender};
    use std::sync::Mutex;
    use std::thread::{self, JoinHandle};

    use boa_engine::object::ObjectInitializer;
    use boa_engine::property::Attribute;
    use boa_engine::{Context, JsArgs, JsResult, JsString, JsValue, NativeFunction, Source, js_string};

    use super::{JsExecutionLimits, JsPageContext, JsRuntime};
    use crate::backend::{DomMutation, EngineError, MutationJournal};
    use crate::semantic::NodeId;

    const WORKER_CHANNEL_BOUND: usize = 16;

    thread_local! {
        static PENDING_MUTATIONS: RefCell<Vec<DomMutation>> = const { RefCell::new(Vec::new()) };
    }

    fn host_set_text(_this: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
        let node_id = args.get_or_undefined(0).to_u32(ctx)?;
        let text = args
            .get_or_undefined(1)
            .to_string(ctx)?
            .to_std_string_escaped();
        PENDING_MUTATIONS.with(|queue| {
            queue.borrow_mut().push(DomMutation::SetText {
                node_id: NodeId(u64::from(node_id)),
                text,
            });
        });
        Ok(JsValue::undefined())
    }

    fn host_set_attribute(
        _this: &JsValue,
        args: &[JsValue],
        ctx: &mut Context,
    ) -> JsResult<JsValue> {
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
        PENDING_MUTATIONS.with(|queue| {
            queue.borrow_mut().push(DomMutation::SetAttribute {
                node_id: NodeId(u64::from(node_id)),
                name,
                value,
            });
        });
        Ok(JsValue::undefined())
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
            .function(NativeFunction::from_fn_ptr(host_set_text), js_string!("setText"), 2)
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

    fn init_context(limits: JsExecutionLimits) -> Result<Context, EngineError> {
        let mut context = Context::default();
        apply_runtime_limits(&mut context, limits);
        register_location_global(&mut context, "")?;
        register_document_global(&mut context, "", "")?;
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

        *last_page = Some(page.clone());
        Ok(())
    }

    fn eval_in_context(
        context: &mut Context,
        script: &str,
        page: &JsPageContext,
        last_page: &mut Option<JsPageContext>,
    ) -> Result<(String, Vec<DomMutation>), EngineError> {
        PENDING_MUTATIONS.with(|queue| queue.borrow_mut().clear());

        sync_page_globals(context, page, last_page)?;

        let eval_result = context
            .eval(Source::from_bytes(script.as_bytes()))
            .and_then(|value| value.to_string(context));

        match eval_result {
            Ok(js_str) => {
                let mutations = PENDING_MUTATIONS.with(|queue| std::mem::take(&mut *queue.borrow_mut()));
                Ok((js_str.to_std_string_escaped(), mutations))
            }
            Err(err) => {
                PENDING_MUTATIONS.with(|queue| queue.borrow_mut().clear());
                Err(EngineError::ScriptError(err.to_string()))
            }
        }
    }

    #[cfg(test)]
    struct AliveGuard(Arc<AtomicBool>);

    #[cfg(test)]
    impl Drop for AliveGuard {
        fn drop(&mut self) {
            self.0.store(false, Ordering::SeqCst);
        }
    }

    /// Pure-Rust ECMAScript runtime powered by `boa_engine`.
    ///
    /// Owns a dedicated background worker thread hosting a persistent `boa_engine::Context`
    /// so JavaScript globals, variables, and closures persist across consecutive evaluations
    /// within the same document and are cleanly reset on navigation via [`JsRuntime::reset`].
    pub struct BoaJsRuntime {
        limits: JsExecutionLimits,
        tx: Mutex<Option<SyncSender<WorkerCommand>>>,
        worker: Option<JoinHandle<()>>,
        #[cfg(test)]
        worker_alive: Arc<AtomicBool>,
    }

    impl fmt::Debug for BoaJsRuntime {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("BoaJsRuntime")
                .field("limits", &self.limits)
                .field("worker_active", &self.worker.is_some())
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
        #[must_use]
        pub fn with_limits(limits: JsExecutionLimits) -> Self {
            let (tx, rx) = mpsc::sync_channel::<WorkerCommand>(WORKER_CHANNEL_BOUND);
            #[cfg(test)]
            let worker_alive = Arc::new(AtomicBool::new(true));
            #[cfg(test)]
            let worker_alive_thread = Arc::clone(&worker_alive);

            let spawned = thread::Builder::new()
                .name("boa-js-worker".to_owned())
                .spawn(move || {
                    #[cfg(test)]
                    let _alive_guard = AliveGuard(worker_alive_thread);

                    let mut context = match init_context(limits) {
                        Ok(ctx) => ctx,
                        Err(_) => return,
                    };
                    let mut last_page: Option<JsPageContext> = None;

                    while let Ok(cmd) = rx.recv() {
                        match cmd {
                            WorkerCommand::Eval {
                                script,
                                page,
                                reply,
                            } => {
                                let res = eval_in_context(
                                    &mut context,
                                    &script,
                                    &page,
                                    &mut last_page,
                                )
                                .map(|(out, _)| out);
                                let _ = reply.send(res);
                            }
                            WorkerCommand::EvalWithJournal {
                                script,
                                page,
                                reply,
                            } => {
                                let res = eval_in_context(
                                    &mut context,
                                    &script,
                                    &page,
                                    &mut last_page,
                                );
                                let _ = reply.send(res);
                            }
                            WorkerCommand::Reset { reply } => {
                                PENDING_MUTATIONS.with(|queue| queue.borrow_mut().clear());
                                let res = match init_context(limits) {
                                    Ok(fresh) => {
                                        context = fresh;
                                        last_page = None;
                                        Ok(())
                                    }
                                    Err(err) => Err(err),
                                };
                                let _ = reply.send(res);
                            }
                        }
                    }
                });

            match spawned {
                Ok(handle) => Self {
                    limits,
                    tx: Mutex::new(Some(tx)),
                    worker: Some(handle),
                    #[cfg(test)]
                    worker_alive,
                },
                Err(_) => {
                    #[cfg(test)]
                    worker_alive.store(false, Ordering::SeqCst);
                    Self {
                        limits,
                        tx: Mutex::new(None),
                        worker: None,
                        #[cfg(test)]
                        worker_alive,
                    }
                }
            }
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

        fn validate_script(&self, script: &str) -> Result<(), EngineError> {
            if script.len() > self.limits.max_script_bytes {
                return Err(EngineError::ScriptError(format!(
                    "script exceeds maximum allowed size of {} bytes (got {} bytes)",
                    self.limits.max_script_bytes,
                    script.len()
                )));
            }

            if script.trim().is_empty() {
                return Err(EngineError::ScriptError(
                    "script cannot be empty".to_owned(),
                ));
            }

            Ok(())
        }

        fn send_command(&self, cmd: WorkerCommand) -> Result<(), EngineError> {
            let guard = self.tx.lock().map_err(|_| {
                EngineError::ScriptError("JavaScript worker channel mutex poisoned".to_owned())
            })?;
            let Some(sender) = guard.as_ref() else {
                return Err(EngineError::ScriptError(
                    "JavaScript worker thread is not running".to_owned(),
                ));
            };
            sender.send(cmd).map_err(|_| {
                EngineError::ScriptError("JavaScript worker thread disconnected".to_owned())
            })
        }
    }

    impl Drop for BoaJsRuntime {
        fn drop(&mut self) {
            // Drop the command sender first so `rx.recv()` on the worker thread exits cleanly.
            let mut guard = self
                .tx
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = guard.take();
            drop(guard);

            if let Some(handle) = self.worker.take() {
                let _ = handle.join();
            }
        }
    }

    impl JsRuntime for BoaJsRuntime {
        fn eval(&mut self, script: &str, page: &JsPageContext) -> Result<String, EngineError> {
            self.validate_script(script)?;

            let (reply_tx, reply_rx) = mpsc::sync_channel(1);
            self.send_command(WorkerCommand::Eval {
                script: script.to_owned(),
                page: page.clone(),
                reply: reply_tx,
            })?;

            reply_rx.recv().map_err(|_| {
                EngineError::ScriptError("JavaScript worker thread disconnected".to_owned())
            })?
        }

        fn eval_with_journal(
            &mut self,
            script: &str,
            page: &JsPageContext,
            journal: &mut dyn MutationJournal,
        ) -> Result<String, EngineError> {
            self.validate_script(script)?;

            let (reply_tx, reply_rx) = mpsc::sync_channel(1);
            self.send_command(WorkerCommand::EvalWithJournal {
                script: script.to_owned(),
                page: page.clone(),
                reply: reply_tx,
            })?;

            let (output, mutations) = reply_rx.recv().map_err(|_| {
                EngineError::ScriptError("JavaScript worker thread disconnected".to_owned())
            })??;

            for mutation in mutations {
                journal.record(mutation);
            }

            Ok(output)
        }

        fn reset(&mut self) {
            let (reply_tx, reply_rx) = mpsc::sync_channel(1);
            if self
                .send_command(WorkerCommand::Reset { reply: reply_tx })
                .is_ok()
            {
                let _ = reply_rx.recv();
            }
        }
    }
}

#[cfg(feature = "js")]
pub use boa_worker::BoaJsRuntime;

/// Fallback runtime used when the `js` feature is disabled.
#[derive(Debug, Default)]
pub struct DisabledJsRuntime;

impl JsRuntime for DisabledJsRuntime {
    fn eval(&mut self, _script: &str, _page: &JsPageContext) -> Result<String, EngineError> {
        Err(EngineError::ScriptError(
            "JavaScript runtime disabled (enable the `js` feature)".to_owned(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn execution_limits_default_values_are_bounded() {
        let limits = JsExecutionLimits::default();
        assert!(limits.loop_iteration_limit > 0);
        assert!(limits.loop_iteration_limit < u64::MAX);
        assert!(limits.recursion_limit > 0);
        assert!(limits.stack_size_limit > 0);
        assert!(limits.backtrace_limit > 0);
        assert!(limits.max_script_bytes > 0);
    }

    #[test]
    fn disabled_js_runtime_returns_script_error() {
        let mut rt = DisabledJsRuntime;
        rt.reset();
        let err = rt.eval("1 + 1", &JsPageContext::default()).unwrap_err();
        match err {
            EngineError::ScriptError(msg) => assert!(msg.contains("disabled")),
            other => panic!("expected ScriptError, got {other:?}"),
        }
    }

    #[cfg(feature = "js")]
    #[test]
    fn boa_evaluates_ecmascript_and_exposes_page_context() {
        let mut rt = BoaJsRuntime::new();
        let ctx = JsPageContext {
            url: "https://example.org/app".to_owned(),
            title: "Example App".to_owned(),
        };

        let sum = rt.eval("2 + 40", &ctx).expect("arithmetic should succeed");
        assert_eq!(sum, "42");

        let title = rt
            .eval("document.title + ' @ ' + location.href", &ctx)
            .expect("page globals should resolve");
        assert_eq!(title, "Example App @ https://example.org/app");

        let doc_url = rt
            .eval("document.URL", &ctx)
            .expect("document.URL should resolve");
        assert_eq!(doc_url, "https://example.org/app");
    }

    #[cfg(feature = "js")]
    #[test]
    fn boa_reports_syntax_and_runtime_errors() {
        let mut rt = BoaJsRuntime::new();
        let ctx = JsPageContext::default();
        let syntax_err = rt.eval("function (", &ctx).unwrap_err();
        assert!(matches!(syntax_err, EngineError::ScriptError(_)));

        let runtime_err = rt
            .eval("throw new TypeError('adversarial failure')", &ctx)
            .unwrap_err();
        match runtime_err {
            EngineError::ScriptError(msg) => assert!(msg.contains("adversarial failure")),
            other => panic!("expected ScriptError, got {other:?}"),
        }
    }

    #[cfg(feature = "js")]
    #[test]
    fn boa_rejects_empty_and_whitespace_scripts() {
        let mut rt = BoaJsRuntime::new();
        let ctx = JsPageContext::default();
        for empty in ["", "   ", "\n\t\r "] {
            let err = rt.eval(empty, &ctx).unwrap_err();
            assert!(matches!(err, EngineError::ScriptError(_)));
        }
    }

    #[cfg(feature = "js")]
    #[test]
    fn boa_rejects_oversized_scripts_before_parsing() {
        let limits = JsExecutionLimits {
            max_script_bytes: 32,
            ..JsExecutionLimits::default()
        };
        let mut rt = BoaJsRuntime::with_limits(limits);
        assert_eq!(rt.limits(), limits);
        let ctx = JsPageContext::default();

        // Even syntactically invalid or whitespace-only oversized input must hit the size cap first.
        for oversized in ["1 + ".repeat(16), " ".repeat(64), "function (".repeat(10)] {
            let err = rt.eval(&oversized, &ctx).unwrap_err();
            match err {
                EngineError::ScriptError(msg) => assert!(msg.contains("maximum allowed size")),
                other => panic!("expected ScriptError, got {other:?}"),
            }
        }
    }

    #[cfg(feature = "js")]
    #[test]
    fn boa_terminates_infinite_loops() {
        let mut rt = BoaJsRuntime::new();
        let ctx = JsPageContext::default();

        for script in ["while (true) {}", "for (;;) {}"] {
            let err = rt.eval(script, &ctx).unwrap_err();
            assert!(matches!(err, EngineError::ScriptError(_)));
        }
    }

    #[cfg(feature = "js")]
    #[test]
    fn boa_terminates_deep_recursion() {
        let mut rt = BoaJsRuntime::new();
        let ctx = JsPageContext::default();
        let err = rt
            .eval("(function f(n) { return f(n + 1); })(0)", &ctx)
            .unwrap_err();
        assert!(matches!(err, EngineError::ScriptError(_)));
    }

    #[cfg(feature = "js")]
    #[test]
    fn boa_terminates_stack_exhaustion() {
        let limits = JsExecutionLimits {
            stack_size_limit: 32,
            recursion_limit: 1024,
            ..JsExecutionLimits::default()
        };
        let mut rt = BoaJsRuntime::with_limits(limits);
        let ctx = JsPageContext::default();
        let script = "(function f(a, b, c, d, e, f2, g, h) { return a + f(a, b, c, d, e, f2, g, h); })(1,2,3,4,5,6,7,8)";
        let err = rt.eval(script, &ctx).unwrap_err();
        assert!(matches!(err, EngineError::ScriptError(_)));
    }

    #[cfg(feature = "js")]
    #[test]
    fn boa_terminates_to_string_and_to_primitive_loop_traps() {
        let mut rt = BoaJsRuntime::new();
        let ctx = JsPageContext::default();

        let to_string_err = rt
            .eval("({ toString() { while (true) {} } })", &ctx)
            .unwrap_err();
        assert!(matches!(to_string_err, EngineError::ScriptError(_)));

        let to_primitive_err = rt
            .eval("({ [Symbol.toPrimitive]() { while (true) {} } })", &ctx)
            .unwrap_err();
        assert!(matches!(to_primitive_err, EngineError::ScriptError(_)));
    }

    #[cfg(feature = "js")]
    #[test]
    fn boa_with_limits_enforces_custom_loop_threshold() {
        let ctx = JsPageContext::default();
        let loop_script = "let x = 0; for (let i = 0; i < 20; i++) { x += i; } x";

        let mut tight = BoaJsRuntime::with_limits(JsExecutionLimits {
            loop_iteration_limit: 5,
            ..JsExecutionLimits::default()
        });
        assert!(matches!(
            tight.eval(loop_script, &ctx),
            Err(EngineError::ScriptError(_))
        ));

        let mut sufficient = BoaJsRuntime::with_limits(JsExecutionLimits {
            loop_iteration_limit: 100,
            ..JsExecutionLimits::default()
        });
        assert_eq!(
            sufficient
                .eval(loop_script, &ctx)
                .expect("loop within custom limit should succeed"),
            "190"
        );
    }

    #[cfg(feature = "js")]
    #[test]
    fn boa_native_globals_preserve_special_characters_without_injection() {
        let mut rt = BoaJsRuntime::new();
        let tricky_url = "https://example.org/?q=\"a\"&k='b'\\c\nd\re\u{2028}f\u{2029}g\"}; globalThis.pwned = true; //";
        let tricky_title =
            "Title \"quoted\" 'single' \\slash\\\nline2\r\nsep:\u{2028}\u{2029}`${1+1}`";
        let ctx = JsPageContext {
            url: tricky_url.to_owned(),
            title: tricky_title.to_owned(),
        };

        assert_eq!(
            rt.eval("location.href", &ctx)
                .expect("location.href should round-trip"),
            tricky_url
        );
        assert_eq!(
            rt.eval("document.URL", &ctx)
                .expect("document.URL should round-trip"),
            tricky_url
        );
        assert_eq!(
            rt.eval("document.title", &ctx)
                .expect("document.title should round-trip"),
            tricky_title
        );
        assert_eq!(
            rt.eval("typeof globalThis.pwned", &ctx)
                .expect("injection check should succeed"),
            "undefined"
        );
    }

    #[cfg(feature = "js")]
    #[test]
    fn boa_runtime_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<BoaJsRuntime>();
    }

    #[cfg(feature = "js")]
    #[test]
    fn boa_persists_globals_and_closures_and_clears_on_reset() {
        let mut rt = BoaJsRuntime::new();
        let ctx = JsPageContext {
            url: "https://example.org/state".to_owned(),
            title: "State".to_owned(),
        };

        assert_eq!(rt.eval("globalThis.x = 41", &ctx).unwrap(), "41");
        assert_eq!(rt.eval("globalThis.x + 1", &ctx).unwrap(), "42");

        rt.eval(
            "function makeAdder(base) { return (v) => base + v; } globalThis.add10 = makeAdder(10);",
            &ctx,
        )
        .expect("closure definition should succeed");
        assert_eq!(rt.eval("globalThis.add10(32)", &ctx).unwrap(), "42");

        rt.reset();

        assert_eq!(rt.eval("typeof globalThis.x", &ctx).unwrap(), "undefined");
        assert_eq!(
            rt.eval("typeof globalThis.add10", &ctx).unwrap(),
            "undefined"
        );
        assert_eq!(rt.eval("document.title", &ctx).unwrap(), "State");
    }

    #[cfg(feature = "js")]
    #[test]
    fn boa_worker_remains_healthy_after_limit_breaches_and_exceptions() {
        let mut rt = BoaJsRuntime::with_limits(JsExecutionLimits {
            loop_iteration_limit: 64,
            recursion_limit: 24,
            stack_size_limit: 256,
            backtrace_limit: 8,
            max_script_bytes: 1024,
        });
        let ctx = JsPageContext::default();

        rt.eval("globalThis.alive = 1", &ctx).unwrap();

        assert!(matches!(
            rt.eval("while (true) {}", &ctx),
            Err(EngineError::ScriptError(_))
        ));
        assert!(matches!(
            rt.eval("(function f(n) { return f(n + 1); })(0)", &ctx),
            Err(EngineError::ScriptError(_))
        ));
        assert!(matches!(
            rt.eval("({ toString() { while (true) {} } })", &ctx),
            Err(EngineError::ScriptError(_))
        ));
        assert!(matches!(
            rt.eval("function (", &ctx),
            Err(EngineError::ScriptError(_))
        ));
        assert!(matches!(
            rt.eval("throw new Error('boom')", &ctx),
            Err(EngineError::ScriptError(_))
        ));

        // Subsequent evaluations on the same realm must still succeed with state intact.
        assert_eq!(rt.eval("globalThis.alive += 41", &ctx).unwrap(), "42");
        assert_eq!(
            rt.eval("let s = 0; for (let i = 0; i < 10; i++) s += i; s", &ctx)
                .unwrap(),
            "45"
        );
    }

    #[cfg(feature = "js")]
    #[test]
    fn boa_drop_cleanly_terminates_and_joins_worker_thread() {
        let mut rt = BoaJsRuntime::new();
        let alive = rt.worker_alive_flag();
        assert!(alive.load(std::sync::atomic::Ordering::SeqCst));

        assert_eq!(
            rt.eval("1 + 1", &JsPageContext::default()).unwrap(),
            "2"
        );

        drop(rt);

        // `Drop` closes the command channel and joins the worker thread before returning.
        assert!(!alive.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[cfg(feature = "js")]
    #[test]
    fn boa_eval_with_journal_records_mutations_on_persistent_realm_and_discards_failed_eval() {
        use crate::backend::{DomMutation, InMemoryMutationJournal};
        use crate::semantic::NodeId;

        let mut rt = BoaJsRuntime::new();
        let ctx = JsPageContext {
            url: "https://example.org/journal".to_owned(),
            title: "Journal".to_owned(),
        };
        let mut journal = InMemoryMutationJournal::new();

        rt.eval("globalThis.label = 'Updated'", &ctx).unwrap();

        let out = rt
            .eval_with_journal(
                "document.setText(7, globalThis.label); document.setAttribute(7, 'data-ok', 'yes'); 'done'",
                &ctx,
                &mut journal,
            )
            .expect("eval_with_journal should succeed");
        assert_eq!(out, "done");

        let recorded = journal.drain();
        assert_eq!(
            recorded,
            vec![
                DomMutation::SetText {
                    node_id: NodeId(7),
                    text: "Updated".to_owned(),
                },
                DomMutation::SetAttribute {
                    node_id: NodeId(7),
                    name: "data-ok".to_owned(),
                    value: Some("yes".to_owned()),
                },
            ]
        );

        // A script that mutates and then throws must not commit partial mutations to the journal.
        let err = rt
            .eval_with_journal(
                "document.setText(7, 'ShouldNotCommit'); throw new Error('abort')",
                &ctx,
                &mut journal,
            )
            .unwrap_err();
        assert!(matches!(err, EngineError::ScriptError(_)));
        assert!(journal.is_empty());

        // Subsequent eval_with_journal after reset works cleanly with fresh host bindings.
        rt.reset();
        let out2 = rt
            .eval_with_journal(
                "document.setText(9, typeof globalThis.label); 'ok'",
                &ctx,
                &mut journal,
            )
            .expect("eval_with_journal after reset should succeed");
        assert_eq!(out2, "ok");
        assert_eq!(
            journal.drain(),
            vec![DomMutation::SetText {
                node_id: NodeId(9),
                text: "undefined".to_owned(),
            }]
        );
    }
}
