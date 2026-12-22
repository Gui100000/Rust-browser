//! Modular Pure-Rust JavaScript execution runtime backed by `boa_engine`.
//!
//! Supports both an isolated subprocess worker runtime (`SubprocessJsRuntime`) with OS-enforced
//! process termination and memory watchdog monitoring, and a hardened in-process fallback runtime
//! (`BoaJsRuntime`) with bounded mutation queues and deadline-enforced replies.
//!
//! When the `js` feature is disabled (e.g. minimal mobile builds), [`DisabledJsRuntime`]
//! reports a clean [`EngineError::ScriptError`] without pulling in `boa_engine`.

#[cfg(feature = "js")]
mod boa_worker;
#[cfg(feature = "js")]
mod protocol;
#[cfg(feature = "js")]
mod subprocess;
#[cfg(test)]
mod tests;
#[cfg(feature = "js")]
mod web_apis;
mod webauthn_bridge;

use serde::{Deserialize, Serialize};

use crate::backend::{EngineError, MutationJournal};

/// Deterministic execution limits enforced by [`JsRuntime`] implementations such as
/// `BoaJsRuntime` and `SubprocessJsRuntime`.
///
/// This type is always available regardless of whether the `js` Cargo feature is enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Wall-clock deadline in milliseconds for a single evaluation call.
    #[serde(default = "default_execution_timeout_ms")]
    pub execution_timeout_ms: u64,
    /// Maximum resident memory budget in bytes enforced by the subprocess watchdog.
    #[serde(default = "default_max_heap_bytes")]
    pub max_heap_bytes: usize,
    /// Maximum number of queued DOM mutations permitted during a single evaluation.
    #[serde(default = "default_max_pending_mutations")]
    pub max_pending_mutations: usize,
    /// Maximum total UTF-8 payload bytes of queued DOM mutations during a single evaluation.
    #[serde(default = "default_max_pending_mutation_bytes")]
    pub max_pending_mutation_bytes: usize,
    /// Maximum allowed UTF-8 byte length of the stringified evaluation result.
    #[serde(default = "default_max_output_bytes")]
    pub max_output_bytes: usize,
}

const fn default_execution_timeout_ms() -> u64 {
    JsExecutionLimits::DEFAULT_EXECUTION_TIMEOUT_MS
}

const fn default_max_heap_bytes() -> usize {
    JsExecutionLimits::DEFAULT_MAX_HEAP_BYTES
}

const fn default_max_pending_mutations() -> usize {
    JsExecutionLimits::DEFAULT_MAX_PENDING_MUTATIONS
}

const fn default_max_pending_mutation_bytes() -> usize {
    JsExecutionLimits::DEFAULT_MAX_PENDING_MUTATION_BYTES
}

const fn default_max_output_bytes() -> usize {
    JsExecutionLimits::DEFAULT_MAX_OUTPUT_BYTES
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

    /// Safe default wall-clock execution timeout in milliseconds (`2_000 ms`).
    pub const DEFAULT_EXECUTION_TIMEOUT_MS: u64 = 2_000;
    /// Minimum clamped wall-clock execution timeout in milliseconds (`10 ms`).
    pub const MIN_EXECUTION_TIMEOUT_MS: u64 = 10;
    /// Maximum clamped wall-clock execution timeout in milliseconds (`30_000 ms`).
    pub const MAX_EXECUTION_TIMEOUT_MS: u64 = 30_000;

    /// Safe default resident heap memory ceiling in bytes (`64 MiB`).
    pub const DEFAULT_MAX_HEAP_BYTES: usize = 64 * 1024 * 1024;
    /// Minimum clamped resident heap memory ceiling in bytes (`1 MiB`).
    pub const MIN_MAX_HEAP_BYTES: usize = 1024 * 1024;
    /// Maximum clamped resident heap memory ceiling in bytes (`512 MiB`).
    pub const MAX_MAX_HEAP_BYTES: usize = 512 * 1024 * 1024;

    /// Safe default maximum queued DOM mutations per evaluation (`1_024`).
    pub const DEFAULT_MAX_PENDING_MUTATIONS: usize = 1_024;
    /// Minimum clamped queued DOM mutations per evaluation (`1`).
    pub const MIN_MAX_PENDING_MUTATIONS: usize = 1;
    /// Maximum clamped queued DOM mutations per evaluation (`65_536`).
    pub const MAX_MAX_PENDING_MUTATIONS: usize = 65_536;

    /// Safe default maximum queued DOM mutation payload bytes per evaluation (`256 KiB`).
    pub const DEFAULT_MAX_PENDING_MUTATION_BYTES: usize = 256 * 1024;
    /// Minimum clamped queued DOM mutation payload bytes per evaluation (`64 B`).
    pub const MIN_MAX_PENDING_MUTATION_BYTES: usize = 64;
    /// Maximum clamped queued DOM mutation payload bytes per evaluation (`8 MiB`).
    pub const MAX_MAX_PENDING_MUTATION_BYTES: usize = 8 * 1024 * 1024;

    /// Safe default maximum stringified output length in bytes (`256 KiB`).
    pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 256 * 1024;
    /// Minimum clamped stringified output length in bytes (`16 B`).
    pub const MIN_MAX_OUTPUT_BYTES: usize = 16;
    /// Maximum clamped stringified output length in bytes (`4 MiB`).
    pub const MAX_MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

    /// Returns a copy of these limits with all resource bounds clamped to safe operating ranges.
    #[must_use]
    pub const fn clamped(self) -> Self {
        Self {
            loop_iteration_limit: clamp_u64(self.loop_iteration_limit, 1, u64::MAX - 1),
            recursion_limit: clamp_usize(self.recursion_limit, 1, 65_536),
            stack_size_limit: clamp_usize(self.stack_size_limit, 1, 1_048_576),
            backtrace_limit: clamp_usize(self.backtrace_limit, 1, 1_024),
            max_script_bytes: clamp_usize(self.max_script_bytes, 1, 16 * 1024 * 1024),
            execution_timeout_ms: clamp_u64(
                self.execution_timeout_ms,
                Self::MIN_EXECUTION_TIMEOUT_MS,
                Self::MAX_EXECUTION_TIMEOUT_MS,
            ),
            max_heap_bytes: clamp_usize(
                self.max_heap_bytes,
                Self::MIN_MAX_HEAP_BYTES,
                Self::MAX_MAX_HEAP_BYTES,
            ),
            max_pending_mutations: clamp_usize(
                self.max_pending_mutations,
                Self::MIN_MAX_PENDING_MUTATIONS,
                Self::MAX_MAX_PENDING_MUTATIONS,
            ),
            max_pending_mutation_bytes: clamp_usize(
                self.max_pending_mutation_bytes,
                Self::MIN_MAX_PENDING_MUTATION_BYTES,
                Self::MAX_MAX_PENDING_MUTATION_BYTES,
            ),
            max_output_bytes: clamp_usize(
                self.max_output_bytes,
                Self::MIN_MAX_OUTPUT_BYTES,
                Self::MAX_MAX_OUTPUT_BYTES,
            ),
        }
    }
}

const fn clamp_u64(val: u64, min: u64, max: u64) -> u64 {
    if val < min {
        min
    } else if val > max {
        max
    } else {
        val
    }
}

const fn clamp_usize(val: usize, min: usize, max: usize) -> usize {
    if val < min {
        min
    } else if val > max {
        max
    } else {
        val
    }
}

impl Default for JsExecutionLimits {
    fn default() -> Self {
        Self {
            loop_iteration_limit: Self::DEFAULT_LOOP_ITERATION_LIMIT,
            recursion_limit: Self::DEFAULT_RECURSION_LIMIT,
            stack_size_limit: Self::DEFAULT_STACK_SIZE_LIMIT,
            backtrace_limit: Self::DEFAULT_BACKTRACE_LIMIT,
            max_script_bytes: Self::DEFAULT_MAX_SCRIPT_BYTES,
            execution_timeout_ms: Self::DEFAULT_EXECUTION_TIMEOUT_MS,
            max_heap_bytes: Self::DEFAULT_MAX_HEAP_BYTES,
            max_pending_mutations: Self::DEFAULT_MAX_PENDING_MUTATIONS,
            max_pending_mutation_bytes: Self::DEFAULT_MAX_PENDING_MUTATION_BYTES,
            max_output_bytes: Self::DEFAULT_MAX_OUTPUT_BYTES,
        }
    }
}

const fn default_true() -> bool {
    true
}

/// Page metadata exposed to the JavaScript execution context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsPageContext {
    /// Active document URL exposed via `location.href` and `document.URL`.
    pub url: String,
    /// Active document title exposed via `document.title`.
    pub title: String,
    /// Active Global Privacy Control preference exposed via `navigator.globalPrivacyControl`.
    #[serde(default = "default_true")]
    pub global_privacy_control: bool,
    /// Active Do Not Track preference exposed via `navigator.doNotTrack` (`"1"` or `null`).
    #[serde(default)]
    pub send_do_not_track: bool,
}

impl Default for JsPageContext {
    fn default() -> Self {
        Self {
            url: String::new(),
            title: String::new(),
            global_privacy_control: true,
            send_do_not_track: false,
        }
    }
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

    /// Evaluates multiple JavaScript snippets in document order, recording any host-bound DOM
    /// mutations into `journal` and returning per-script results so non-fatal errors in one
    /// script remain isolated from subsequent scripts.
    fn eval_batch_with_journal(
        &mut self,
        scripts: &[&str],
        page: &JsPageContext,
        journal: &mut dyn MutationJournal,
    ) -> Vec<Result<String, EngineError>> {
        scripts
            .iter()
            .map(|script| self.eval_with_journal(script, page, journal))
            .collect()
    }

    /// Resets the JavaScript execution realm to a clean state (e.g. on page navigation).
    fn reset(&mut self) {}
}

#[cfg(feature = "js")]
pub(crate) fn validate_script(script: &str, limits: JsExecutionLimits) -> Result<(), EngineError> {
    if script.len() > limits.max_script_bytes {
        return Err(EngineError::ScriptError(format!(
            "script exceeds maximum allowed size of {} bytes (got {} bytes)",
            limits.max_script_bytes,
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

#[cfg(feature = "js")]
pub use boa_worker::BoaJsRuntime;
#[cfg(feature = "js")]
pub use subprocess::{
    SubprocessJsRuntime, SubprocessJsWorkerConfig, run_js_worker_loop, run_js_worker_stdio,
};

pub use webauthn_bridge::{
    DisabledJsWebAuthnHost, JsWebAuthnAssertionRequest, JsWebAuthnAssertionResponse,
    JsWebAuthnCreationRequest, JsWebAuthnCreationResponse, JsWebAuthnError, JsWebAuthnErrorKind,
    JsWebAuthnHost,
};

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
