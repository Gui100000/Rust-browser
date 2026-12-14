//! Modular Pure-Rust JavaScript execution runtime backed by `boa_engine`.
//!
//! When the `js` feature is disabled (e.g. minimal mobile builds), [`DisabledJsRuntime`]
//! reports a clean [`EngineError::ScriptError`] without pulling in `boa_engine`.

use crate::backend::EngineError;

/// Page metadata exposed to the JavaScript execution context.
#[derive(Debug, Clone, Default)]
pub struct JsPageContext {
    pub url: String,
    pub title: String,
}

/// Modular JavaScript execution trait behind [`crate::WebEngineBackend`].
pub trait JsRuntime: Send + Sync {
    /// Evaluates a JavaScript snippet within the given page context and returns a stringified result.
    fn eval(&mut self, script: &str, page: &JsPageContext) -> Result<String, EngineError>;
}

/// Pure-Rust ECMAScript runtime powered by `boa_engine`.
#[cfg(feature = "js")]
#[derive(Debug, Default)]
pub struct BoaJsRuntime;

#[cfg(feature = "js")]
impl BoaJsRuntime {
    /// Creates a new Pure-Rust [`BoaJsRuntime`].
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

#[cfg(feature = "js")]
impl JsRuntime for BoaJsRuntime {
    fn eval(&mut self, script: &str, page: &JsPageContext) -> Result<String, EngineError> {
        use boa_engine::{Context, Source};

        if script.trim().is_empty() {
            return Err(EngineError::ScriptError(
                "script cannot be empty".to_owned(),
            ));
        }

        // Create a fresh sandboxed boa_engine::Context per evaluation so BoaJsRuntime
        // remains cleanly Send + Sync across async/worker boundaries.
        let mut context = Context::default();

        // Expose minimal `location` and `document` globals for page-aware scripts.
        let url_json = serde_json::to_string(&page.url).unwrap_or_else(|_| "\"\"".to_owned());
        let title_json = serde_json::to_string(&page.title).unwrap_or_else(|_| "\"\"".to_owned());
        let bootstrap = format!(
            "globalThis.location = {{ href: {url_json} }}; globalThis.document = {{ title: {title_json}, URL: {url_json} }};"
        );
        context
            .eval(Source::from_bytes(bootstrap.as_bytes()))
            .map_err(|e| EngineError::ScriptError(format!("bootstrap failed: {e}")))?;

        let value = context
            .eval(Source::from_bytes(script.as_bytes()))
            .map_err(|e| EngineError::ScriptError(e.to_string()))?;

        let js_str = value
            .to_string(&mut context)
            .map_err(|e| EngineError::ScriptError(e.to_string()))?;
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

#[cfg(all(test, feature = "js"))]
mod tests {
    use super::*;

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
    }

    #[test]
    fn boa_reports_syntax_and_runtime_errors() {
        let mut rt = BoaJsRuntime::new();
        let ctx = JsPageContext::default();
        let err = rt.eval("function (", &ctx).unwrap_err();
        assert!(matches!(err, EngineError::ScriptError(_)));
    }
}
