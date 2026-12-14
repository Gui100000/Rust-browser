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
#[derive(Debug, Clone, Default)]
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
}

/// Pure-Rust ECMAScript runtime powered by `boa_engine`.
#[cfg(feature = "js")]
#[derive(Debug, Clone, Default)]
pub struct BoaJsRuntime {
    limits: JsExecutionLimits,
}

#[cfg(feature = "js")]
impl BoaJsRuntime {
    /// Creates a new Pure-Rust [`BoaJsRuntime`] configured with safe default [`JsExecutionLimits`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(JsExecutionLimits::default())
    }

    /// Creates a new Pure-Rust [`BoaJsRuntime`] with custom [`JsExecutionLimits`].
    #[must_use]
    pub fn with_limits(limits: JsExecutionLimits) -> Self {
        Self { limits }
    }

    /// Returns the active [`JsExecutionLimits`] enforced by this runtime.
    #[must_use]
    pub const fn limits(&self) -> JsExecutionLimits {
        self.limits
    }
}

#[cfg(feature = "js")]
impl JsRuntime for BoaJsRuntime {
    fn eval(&mut self, script: &str, page: &JsPageContext) -> Result<String, EngineError> {
        let mut noop = crate::backend::InMemoryMutationJournal::new();
        self.eval_with_journal(script, page, &mut noop)
    }

    fn eval_with_journal(
        &mut self,
        script: &str,
        page: &JsPageContext,
        journal: &mut dyn MutationJournal,
    ) -> Result<String, EngineError> {
        use std::cell::RefCell;
        use std::rc::Rc;

        use boa_engine::object::ObjectInitializer;
        use boa_engine::property::Attribute;
        use boa_engine::{Context, JsArgs, JsString, JsValue, NativeFunction, Source, js_string};

        use crate::backend::DomMutation;
        use crate::semantic::NodeId;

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

        // Create a fresh sandboxed boa_engine::Context per evaluation so BoaJsRuntime
        // remains cleanly Send + Sync across async/worker boundaries.
        let mut context = Context::default();

        // Enforce deterministic VM limits before script evaluation and stringification.
        let runtime_limits = context.runtime_limits_mut();
        runtime_limits.set_loop_iteration_limit(self.limits.loop_iteration_limit);
        runtime_limits.set_recursion_limit(self.limits.recursion_limit);
        runtime_limits.set_stack_size_limit(self.limits.stack_size_limit);
        runtime_limits.set_backtrace_limit(self.limits.backtrace_limit);

        let recorded: Rc<RefCell<Vec<DomMutation>>> = Rc::new(RefCell::new(Vec::new()));
        let set_text_queue = Rc::clone(&recorded);
        // SAFETY: `set_text_queue` contains only plain Rust `DomMutation` values and holds no Boa
        // GC-managed `Gc<T>` pointers, so no GC trace hook is required.
        let set_text_fn = unsafe {
            NativeFunction::from_closure(move |_this, args, ctx| {
                let node_id = args.get_or_undefined(0).to_u32(ctx)?;
                let text = args
                    .get_or_undefined(1)
                    .to_string(ctx)?
                    .to_std_string_escaped();
                set_text_queue.borrow_mut().push(DomMutation::SetText {
                    node_id: NodeId(u64::from(node_id)),
                    text,
                });
                Ok(JsValue::undefined())
            })
        };

        let set_attr_queue = Rc::clone(&recorded);
        // SAFETY: `set_attr_queue` contains only plain Rust `DomMutation` values and holds no Boa
        // GC-managed `Gc<T>` pointers, so no GC trace hook is required.
        let set_attr_fn = unsafe {
            NativeFunction::from_closure(move |_this, args, ctx| {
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
                set_attr_queue.borrow_mut().push(DomMutation::SetAttribute {
                    node_id: NodeId(u64::from(node_id)),
                    name,
                    value,
                });
                Ok(JsValue::undefined())
            })
        };

        // Expose minimal `location` and `document` globals natively without JS interpolation.
        let location = ObjectInitializer::new(&mut context)
            .property(
                js_string!("href"),
                JsString::from(page.url.as_str()),
                Attribute::all(),
            )
            .build();
        context
            .register_global_property(js_string!("location"), location, Attribute::all())
            .map_err(|e| EngineError::ScriptError(format!("bootstrap failed: {e}")))?;

        let document = ObjectInitializer::new(&mut context)
            .property(
                js_string!("title"),
                JsString::from(page.title.as_str()),
                Attribute::all(),
            )
            .property(
                js_string!("URL"),
                JsString::from(page.url.as_str()),
                Attribute::all(),
            )
            .function(set_text_fn, js_string!("setText"), 2)
            .function(set_attr_fn, js_string!("setAttribute"), 3)
            .build();
        context
            .register_global_property(js_string!("document"), document, Attribute::all())
            .map_err(|e| EngineError::ScriptError(format!("bootstrap failed: {e}")))?;

        let value = context
            .eval(Source::from_bytes(script.as_bytes()))
            .map_err(|e| EngineError::ScriptError(e.to_string()))?;

        let js_str = value
            .to_string(&mut context)
            .map_err(|e| EngineError::ScriptError(e.to_string()))?;

        for mutation in recorded.borrow_mut().drain(..) {
            journal.record(mutation);
        }

        Ok(js_str.to_std_string_escaped())
    }
}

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
}
