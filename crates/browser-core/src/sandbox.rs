//! Pure-Rust WASI sandbox and desktop-gated terminal boundary abstractions.
//!
//! This module defines the cross-device execution boundaries for `browser-core` without
//! depending on concrete Wasm runtimes, OS process APIs, or GUI toolkits:
//!
//! - [`WasiResourceLimits`], [`WasiExecutionRequest`], [`WasiExecutionResult`], and
//!   [`WasiSandbox`] provide deterministic fuel-, memory-, timeout-, and virtual-directory-scoped
//!   WASI execution contracts that run uniformly across Desktop, Tablet, and Phone targets.
//! - [`NoopWasiSandbox`] and [`PolicyCheckingWasiSandbox`] provide deterministic reference
//!   implementations for testing and policy enforcement.
//! - [`TerminalCommandRequest`], [`TerminalCommandResult`], [`TerminalApprovalToken`], and
//!   [`TerminalBackend`] define the desktop-only native terminal boundary guarded by a
//!   non-forgeable human approval token.
//! - [`SandboxExecutionPolicy`] fails closed across device form factors and [`TrustLevel`]
//!   taint boundaries: [`SandboxTarget::TerminalCommand`] is unconditionally denied on
//!   [`DeviceFormFactor::Tablet`] and [`DeviceFormFactor::Phone`] (directing callers to
//!   [`SandboxTarget::WasiSandbox`]), [`TrustLevel::UntrustedWebContent`] is always denied
//!   from terminal execution even when strict mode is disabled, and
//!   [`TrustLevel::ExternalToolOutput`] always requires explicit human approval
//!   (`WaitingForHuman` + Zero-Token Sleep) before minting a [`TerminalApprovalToken`].

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::audit::redact_sensitive_text;
use crate::device::DeviceFormFactor;
use crate::error::CoreError;
use crate::handoff::HandoffResolution;
use crate::tab::TabId;
use crate::taint::TrustLevel;

/// Maximum permitted deterministic fuel budget for a WASI sandbox execution.
pub const MAX_WASI_FUEL_BUDGET: u64 = 100_000_000;

/// Default deterministic fuel budget for a WASI sandbox execution.
pub const DEFAULT_WASI_FUEL_BUDGET: u64 = 1_000_000;

/// Maximum permitted linear memory allocation (256 MiB) for a WASI sandbox execution.
pub const MAX_WASI_MEMORY_BYTES: usize = 256 * 1024 * 1024;

/// Default linear memory limit (16 MiB) for a WASI sandbox execution.
pub const DEFAULT_WASI_MEMORY_BYTES: usize = 16 * 1024 * 1024;

/// Maximum permitted wall-clock timeout (60 seconds) for a WASI sandbox execution.
pub const MAX_WASI_TIMEOUT_MS: u64 = 60_000;

/// Default wall-clock timeout (5 seconds) for a WASI sandbox execution.
pub const DEFAULT_WASI_TIMEOUT_MS: u64 = 5_000;

/// Maximum number of capability-scoped virtual directories allowed per WASI execution.
pub const MAX_WASI_VIRTUAL_DIRS: usize = 16;

/// Default wall-clock timeout (30 seconds) for a desktop terminal command.
pub const DEFAULT_TERMINAL_TIMEOUT_MS: u64 = 30_000;

/// Maximum permitted wall-clock timeout (5 minutes) for a desktop terminal command.
pub const MAX_TERMINAL_TIMEOUT_MS: u64 = 300_000;

/// Default maximum captured output size (64 KiB) for a desktop terminal command.
pub const DEFAULT_TERMINAL_OUTPUT_CAP_BYTES: usize = 64 * 1024;

/// Hard upper bound on captured output size (1 MiB) for a desktop terminal command.
pub const MAX_TERMINAL_OUTPUT_CAP_BYTES: usize = 1024 * 1024;

/// Sensitive host OS root prefixes that must never be exposed as WASI virtual directories.
const FORBIDDEN_HOST_ROOTS: &[&str] = &[
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/root",
    "/boot",
    "/bin",
    "/sbin",
    "/usr",
    "/lib",
    "/lib64",
    "/var",
    "/home",
    "/users",
    "/windows",
    "/system",
    "/library",
    "/applications",
    "/volumes",
];

const fn default_untrusted_trust() -> TrustLevel {
    TrustLevel::UntrustedWebContent
}

const fn default_wasi_fuel_budget() -> u64 {
    DEFAULT_WASI_FUEL_BUDGET
}

const fn default_wasi_memory_bytes() -> usize {
    DEFAULT_WASI_MEMORY_BYTES
}

const fn default_wasi_timeout_ms() -> u64 {
    DEFAULT_WASI_TIMEOUT_MS
}

const fn default_terminal_timeout_ms() -> u64 {
    DEFAULT_TERMINAL_TIMEOUT_MS
}

const fn default_terminal_output_cap_bytes() -> usize {
    DEFAULT_TERMINAL_OUTPUT_CAP_BYTES
}

/// Validates a single capability-scoped virtual directory path.
///
/// Rejects empty paths, NUL bytes, ASCII control characters, `..` traversal segments,
/// backslashes, `~` home expansion, `:` drive/scheme prefixes, bare `"/"`, and sensitive
/// host OS root prefixes.
fn validate_virtual_dir(dir: &str) -> Result<(), CoreError> {
    let trimmed = dir.trim();
    if trimmed.is_empty() {
        return Err(CoreError::ConfigError(
            "WASI allowed_virtual_dirs entry must not be empty".to_owned(),
        ));
    }
    if dir.contains('\0') {
        return Err(CoreError::ConfigError(
            "WASI allowed_virtual_dirs entry must not contain NUL bytes".to_owned(),
        ));
    }
    if dir.chars().any(char::is_control) {
        return Err(CoreError::ConfigError(
            "WASI allowed_virtual_dirs entry must not contain control characters".to_owned(),
        ));
    }
    if dir.contains("..") {
        return Err(CoreError::ConfigError(
            "WASI allowed_virtual_dirs entry must not contain '..' traversal sequences".to_owned(),
        ));
    }
    if dir.contains('\\') {
        return Err(CoreError::ConfigError(
            "WASI allowed_virtual_dirs entry must use POSIX '/' separators without backslashes"
                .to_owned(),
        ));
    }
    if dir.contains('~') {
        return Err(CoreError::ConfigError(
            "WASI allowed_virtual_dirs entry must not contain '~' host home expansion".to_owned(),
        ));
    }
    if dir.contains(':') {
        return Err(CoreError::ConfigError(
            "WASI allowed_virtual_dirs entry must not contain ':' drive letters or URI schemes"
                .to_owned(),
        ));
    }
    if trimmed == "/" || trimmed.starts_with("//") {
        return Err(CoreError::ConfigError(
            "WASI allowed_virtual_dirs entry must not grant host root '/' or UNC paths".to_owned(),
        ));
    }

    let lower = trimmed.to_ascii_lowercase();
    for forbidden in FORBIDDEN_HOST_ROOTS {
        if lower == *forbidden
            || lower
                .strip_prefix(forbidden)
                .is_some_and(|rest| rest.starts_with('/'))
        {
            return Err(CoreError::ConfigError(format!(
                "WASI allowed_virtual_dirs entry escapes into forbidden host path '{forbidden}'"
            )));
        }
    }

    Ok(())
}

/// Validates that a string contains no NUL bytes.
fn reject_nul_bytes(value: &str, field_name: &str) -> Result<(), CoreError> {
    if value.contains('\0') {
        return Err(CoreError::ConfigError(format!(
            "{field_name} must not contain NUL bytes"
        )));
    }
    Ok(())
}

/// Truncates a string to at most `max_bytes` along a valid UTF-8 character boundary.
///
/// Returns `(truncated_string, was_truncated)`.
fn truncate_utf8_bytes(s: String, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s, false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = s;
    out.truncate(end);
    (out, true)
}

/// Deterministic FNV-1a 64-bit hash helper with length-prefixed framing.
struct Fnv1a64(u64);

impl Fnv1a64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;

    const fn new() -> Self {
        Self(Self::OFFSET_BASIS)
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 ^= u64::from(byte);
            self.0 = self.0.wrapping_mul(Self::PRIME);
        }
    }

    fn write_len_prefixed(&mut self, bytes: &[u8]) {
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.write_bytes(&len.to_le_bytes());
        self.write_bytes(bytes);
    }

    const fn finish(&self) -> u64 {
        self.0
    }
}

/// Deterministic resource limits and capability-scoped virtual directory grants for WASI execution.
///
/// Defaults to zero filesystem access (`allowed_virtual_dirs = []`) and bounded fuel,
/// memory, and wall-clock timeout budgets.
///
/// # Examples
///
/// ```
/// use browser_core::WasiResourceLimits;
///
/// let limits = WasiResourceLimits::new(500_000, 8 * 1024 * 1024, 2_000, vec!["/workspace".into()])
///     .expect("valid WASI limits");
/// assert_eq!(limits.fuel_budget, 500_000);
///
/// // Path traversal and host escape paths are rejected.
/// assert!(WasiResourceLimits::new(100, 1024, 100, vec!["../etc".into()]).is_err());
/// assert!(WasiResourceLimits::new(0, 1024, 100, vec![]).is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasiResourceLimits {
    /// Deterministic instruction fuel budget (`1..=MAX_WASI_FUEL_BUDGET`).
    #[serde(default = "default_wasi_fuel_budget")]
    pub fuel_budget: u64,
    /// Maximum linear memory allocation in bytes (`1..=MAX_WASI_MEMORY_BYTES`).
    #[serde(default = "default_wasi_memory_bytes")]
    pub max_memory_bytes: usize,
    /// Maximum wall-clock execution timeout in milliseconds (`1..=MAX_WASI_TIMEOUT_MS`).
    #[serde(default = "default_wasi_timeout_ms")]
    pub timeout_ms: u64,
    /// Capability-scoped virtual directories mounted into the WASI sandbox.
    #[serde(default)]
    pub allowed_virtual_dirs: Vec<String>,
}

impl Default for WasiResourceLimits {
    fn default() -> Self {
        Self {
            fuel_budget: DEFAULT_WASI_FUEL_BUDGET,
            max_memory_bytes: DEFAULT_WASI_MEMORY_BYTES,
            timeout_ms: DEFAULT_WASI_TIMEOUT_MS,
            allowed_virtual_dirs: Vec::new(),
        }
    }
}

impl WasiResourceLimits {
    /// Constructs and validates a [`WasiResourceLimits`] configuration.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if any budget is out of range or any virtual
    /// directory contains `..`, NUL bytes, or host escape paths.
    pub fn new(
        fuel_budget: u64,
        max_memory_bytes: usize,
        timeout_ms: u64,
        allowed_virtual_dirs: Vec<String>,
    ) -> Result<Self, CoreError> {
        let limits = Self {
            fuel_budget,
            max_memory_bytes,
            timeout_ms,
            allowed_virtual_dirs,
        };
        limits.validate()?;
        Ok(limits)
    }

    /// Validates all resource bounds and virtual directory capabilities.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `fuel_budget`, `max_memory_bytes`, `timeout_ms`,
    /// or `allowed_virtual_dirs` violate sandbox safety bounds.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.fuel_budget == 0 || self.fuel_budget > MAX_WASI_FUEL_BUDGET {
            return Err(CoreError::ConfigError(format!(
                "WASI fuel_budget must be within 1..={MAX_WASI_FUEL_BUDGET}, got {}",
                self.fuel_budget
            )));
        }
        if self.max_memory_bytes == 0 || self.max_memory_bytes > MAX_WASI_MEMORY_BYTES {
            return Err(CoreError::ConfigError(format!(
                "WASI max_memory_bytes must be within 1..={MAX_WASI_MEMORY_BYTES}, got {}",
                self.max_memory_bytes
            )));
        }
        if self.timeout_ms == 0 || self.timeout_ms > MAX_WASI_TIMEOUT_MS {
            return Err(CoreError::ConfigError(format!(
                "WASI timeout_ms must be within 1..={MAX_WASI_TIMEOUT_MS}, got {}",
                self.timeout_ms
            )));
        }
        if self.allowed_virtual_dirs.len() > MAX_WASI_VIRTUAL_DIRS {
            return Err(CoreError::ConfigError(format!(
                "WASI allowed_virtual_dirs exceeds maximum of {MAX_WASI_VIRTUAL_DIRS} entries"
            )));
        }
        for dir in &self.allowed_virtual_dirs {
            validate_virtual_dir(dir)?;
        }
        Ok(())
    }
}

/// Request payload for executing a module inside a [`WasiSandbox`].
///
/// Fails closed on deserialization: omitted [`Self::trust`] defaults to
/// [`TrustLevel::UntrustedWebContent`]. Environment variable values and raw module bytes
/// are redacted in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasiExecutionRequest {
    /// Logical module identifier (e.g., `"html-cleaner-v1"`).
    pub module_id: String,
    /// Optional raw WebAssembly module bytes.
    #[serde(default)]
    pub module_bytes: Vec<u8>,
    /// Optional SHA-256 hex digest metadata for module integrity tracking.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_sha256: Option<String>,
    /// Command-line arguments passed to the WASI module.
    #[serde(default)]
    pub args: Vec<String>,
    /// Environment variables passed to the WASI module (redacted in [`fmt::Debug`]).
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Provenance trust classification of the caller triggering WASI execution.
    #[serde(default = "default_untrusted_trust")]
    pub trust: TrustLevel,
}

impl WasiExecutionRequest {
    /// Constructs a new [`WasiExecutionRequest`] with explicit trust provenance.
    #[must_use]
    pub fn new(module_id: impl Into<String>, trust: TrustLevel) -> Self {
        Self {
            module_id: module_id.into(),
            module_bytes: Vec::new(),
            module_sha256: None,
            args: Vec::new(),
            env: BTreeMap::new(),
            trust,
        }
    }

    /// Validates that the request metadata is well-formed and free of NUL bytes.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `module_id` is empty or any field contains NUL bytes.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.module_id.trim().is_empty() {
            return Err(CoreError::ConfigError(
                "WASI module_id must not be empty".to_owned(),
            ));
        }
        reject_nul_bytes(&self.module_id, "WASI module_id")?;
        if let Some(ref digest) = self.module_sha256 {
            reject_nul_bytes(digest, "WASI module_sha256")?;
        }
        for arg in &self.args {
            reject_nul_bytes(arg, "WASI arg")?;
        }
        for (key, value) in &self.env {
            if key.is_empty() {
                return Err(CoreError::ConfigError(
                    "WASI env variable name must not be empty".to_owned(),
                ));
            }
            reject_nul_bytes(key, "WASI env key")?;
            reject_nul_bytes(value, "WASI env value")?;
        }
        Ok(())
    }
}

impl fmt::Debug for WasiExecutionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WasiExecutionRequest")
            .field("module_id", &self.module_id)
            .field(
                "module_bytes",
                &format!("<{} bytes>", self.module_bytes.len()),
            )
            .field("module_sha256", &self.module_sha256)
            .field("args", &self.args)
            .field("env", &format!("[REDACTED ({} vars)]", self.env.len()))
            .field("trust", &self.trust)
            .finish()
    }
}

/// Deterministic output returned by a [`WasiSandbox`] execution.
///
/// [`fmt::Debug`] applies [`redact_sensitive_text`] to `stdout` and `stderr` so credentials
/// or tokens emitted by guest modules are not leaked into debug logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasiExecutionResult {
    /// Captured standard output from the WASI module.
    pub stdout: String,
    /// Captured standard error from the WASI module.
    pub stderr: String,
    /// Process exit code returned by the WASI module (`0` indicates success).
    pub exit_code: i32,
    /// Deterministic fuel units consumed during execution.
    pub fuel_consumed: u64,
    /// Whether `stdout` or `stderr` was truncated to stay within output bounds.
    #[serde(default)]
    pub truncated: bool,
}

impl fmt::Debug for WasiExecutionResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WasiExecutionResult")
            .field("stdout", &redact_sensitive_text(&self.stdout))
            .field("stderr", &redact_sensitive_text(&self.stderr))
            .field("exit_code", &self.exit_code)
            .field("fuel_consumed", &self.fuel_consumed)
            .field("truncated", &self.truncated)
            .finish()
    }
}

/// Cross-device Pure-Rust WASI/WebAssembly sandbox execution trait.
///
/// Implementations (such as a future `wasmi` adapter) execute guest WASI modules under
/// strict deterministic fuel, memory, timeout, and virtual directory limits on Desktop,
/// Tablet, and Phone targets.
pub trait WasiSandbox: Send + Sync {
    /// Executes `request` under the validated `limits` and returns a [`WasiExecutionResult`].
    ///
    /// # Errors
    /// Returns [`CoreError`] if the request or limits are invalid, policy denies execution,
    /// or execution fails.
    fn execute_wasi(
        &self,
        request: &WasiExecutionRequest,
        limits: &WasiResourceLimits,
    ) -> Result<WasiExecutionResult, CoreError>;
}

/// Deterministic zero-dependency reference [`WasiSandbox`] for unit tests and stubbed runtimes.
///
/// Validates both [`WasiResourceLimits`] and [`WasiExecutionRequest`] and returns a
/// deterministic exit-0 result consuming `1` fuel unit without performing any host I/O.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopWasiSandbox;

impl WasiSandbox for NoopWasiSandbox {
    fn execute_wasi(
        &self,
        request: &WasiExecutionRequest,
        limits: &WasiResourceLimits,
    ) -> Result<WasiExecutionResult, CoreError> {
        limits.validate()?;
        request.validate()?;
        Ok(WasiExecutionResult {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
            fuel_consumed: 1.min(limits.fuel_budget),
            truncated: false,
        })
    }
}

/// Policy-enforcing [`WasiSandbox`] wrapper that validates requests, resource limits,
/// taint rules, and post-execution fuel bounds before and after delegating to an inner sandbox.
#[derive(Debug, Clone)]
pub struct PolicyCheckingWasiSandbox<B = NoopWasiSandbox> {
    form_factor: DeviceFormFactor,
    policy: SandboxExecutionPolicy,
    inner: B,
}

impl PolicyCheckingWasiSandbox<NoopWasiSandbox> {
    /// Creates a policy-checking WASI sandbox backed by [`NoopWasiSandbox`].
    #[must_use]
    pub const fn with_noop(form_factor: DeviceFormFactor, policy: SandboxExecutionPolicy) -> Self {
        Self {
            form_factor,
            policy,
            inner: NoopWasiSandbox,
        }
    }
}

impl<B: WasiSandbox> PolicyCheckingWasiSandbox<B> {
    /// Wraps an arbitrary [`WasiSandbox`] implementation with [`SandboxExecutionPolicy`] enforcement.
    #[must_use]
    pub const fn new(
        form_factor: DeviceFormFactor,
        policy: SandboxExecutionPolicy,
        inner: B,
    ) -> Self {
        Self {
            form_factor,
            policy,
            inner,
        }
    }

    /// Returns the configured [`DeviceFormFactor`].
    #[must_use]
    pub const fn form_factor(&self) -> DeviceFormFactor {
        self.form_factor
    }

    /// Returns a shared reference to the active [`SandboxExecutionPolicy`].
    #[must_use]
    pub const fn policy(&self) -> &SandboxExecutionPolicy {
        &self.policy
    }
}

impl<B: WasiSandbox> WasiSandbox for PolicyCheckingWasiSandbox<B> {
    fn execute_wasi(
        &self,
        request: &WasiExecutionRequest,
        limits: &WasiResourceLimits,
    ) -> Result<WasiExecutionResult, CoreError> {
        limits.validate()?;
        request.validate()?;
        match self
            .policy
            .evaluate_wasi(self.form_factor, request, limits)?
        {
            SandboxDecision::Allow => {
                let result = self.inner.execute_wasi(request, limits)?;
                if result.fuel_consumed > limits.fuel_budget {
                    return Err(CoreError::TaintBlocked(format!(
                        "WASI sandbox exceeded declared fuel budget ({} > {})",
                        result.fuel_consumed, limits.fuel_budget
                    )));
                }
                Ok(result)
            }
            SandboxDecision::RequireHumanApproval { .. } => Err(CoreError::WaitingForHuman),
            SandboxDecision::Deny { reason } => Err(CoreError::TaintBlocked(reason)),
        }
    }
}

/// Execution boundary target evaluated by [`SandboxExecutionPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxTarget {
    /// Cross-device Pure-Rust WASI/WebAssembly sandbox (Desktop, Tablet, Phone).
    WasiSandbox,
    /// Desktop-only native terminal command boundary (denied on Tablet and Phone).
    TerminalCommand,
}

/// Decision returned by [`SandboxExecutionPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum SandboxDecision {
    /// Execution is permitted under the evaluated policy.
    Allow,
    /// Execution must pause for explicit human approval (`WaitingForHuman` + Zero-Token Sleep).
    RequireHumanApproval {
        /// Explanation for why human approval is required.
        reason: String,
    },
    /// Execution is unconditionally denied by policy.
    Deny {
        /// Explanation for why execution was denied.
        reason: String,
    },
}

/// Request payload for executing a desktop-only native terminal command.
///
/// Fails closed on deserialization: omitted [`Self::trust`] defaults to
/// [`TrustLevel::UntrustedWebContent`]. Sensitive environment variables and arguments are
/// redacted in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalCommandRequest {
    /// Executable program name or path (must be non-empty and free of NUL/control characters).
    pub program: String,
    /// Command-line arguments passed to the executable.
    #[serde(default)]
    pub args: Vec<String>,
    /// Optional working directory (must not contain `..` traversal or NUL bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
    /// Environment variables passed to the command (redacted in [`fmt::Debug`]).
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Execution timeout in milliseconds (`1..=MAX_TERMINAL_TIMEOUT_MS`).
    #[serde(default = "default_terminal_timeout_ms")]
    pub timeout_ms: u64,
    /// Maximum combined captured output size in bytes (`1..=MAX_TERMINAL_OUTPUT_CAP_BYTES`).
    #[serde(default = "default_terminal_output_cap_bytes")]
    pub max_output_bytes: usize,
    /// Provenance trust classification of the caller requesting terminal execution.
    #[serde(default = "default_untrusted_trust")]
    pub trust: TrustLevel,
}

impl TerminalCommandRequest {
    /// Constructs a new [`TerminalCommandRequest`] with safe default timeout and output caps.
    #[must_use]
    pub fn new(program: impl Into<String>, args: Vec<String>, trust: TrustLevel) -> Self {
        Self {
            program: program.into(),
            args,
            working_dir: None,
            env: BTreeMap::new(),
            timeout_ms: DEFAULT_TERMINAL_TIMEOUT_MS,
            max_output_bytes: DEFAULT_TERMINAL_OUTPUT_CAP_BYTES,
            trust,
        }
    }

    /// Validates that the terminal command request satisfies safety and resource bounds.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `program` is empty or contains control/NUL chars,
    /// `working_dir` contains `..` or NUL bytes, `args`/`env` contain NUL bytes, or
    /// `timeout_ms` / `max_output_bytes` are out of bounds.
    pub fn validate(&self) -> Result<(), CoreError> {
        let trimmed_program = self.program.trim();
        if trimmed_program.is_empty() {
            return Err(CoreError::ConfigError(
                "terminal command program must not be empty".to_owned(),
            ));
        }
        reject_nul_bytes(&self.program, "terminal command program")?;
        if self.program.chars().any(char::is_control) {
            return Err(CoreError::ConfigError(
                "terminal command program must not contain control characters".to_owned(),
            ));
        }
        for arg in &self.args {
            reject_nul_bytes(arg, "terminal command arg")?;
        }
        if let Some(ref cwd) = self.working_dir {
            if cwd.trim().is_empty() {
                return Err(CoreError::ConfigError(
                    "terminal command working_dir must not be empty when specified".to_owned(),
                ));
            }
            reject_nul_bytes(cwd, "terminal command working_dir")?;
            if cwd.chars().any(char::is_control) {
                return Err(CoreError::ConfigError(
                    "terminal command working_dir must not contain control characters".to_owned(),
                ));
            }
            if cwd.contains("..") {
                return Err(CoreError::ConfigError(
                    "terminal command working_dir must not contain '..' traversal sequences"
                        .to_owned(),
                ));
            }
        }
        for (key, value) in &self.env {
            if key.is_empty() {
                return Err(CoreError::ConfigError(
                    "terminal command env variable name must not be empty".to_owned(),
                ));
            }
            reject_nul_bytes(key, "terminal command env key")?;
            reject_nul_bytes(value, "terminal command env value")?;
        }
        if self.timeout_ms == 0 || self.timeout_ms > MAX_TERMINAL_TIMEOUT_MS {
            return Err(CoreError::ConfigError(format!(
                "terminal command timeout_ms must be within 1..={MAX_TERMINAL_TIMEOUT_MS}, got {}",
                self.timeout_ms
            )));
        }
        if self.max_output_bytes == 0 || self.max_output_bytes > MAX_TERMINAL_OUTPUT_CAP_BYTES {
            return Err(CoreError::ConfigError(format!(
                "terminal command max_output_bytes must be within 1..={MAX_TERMINAL_OUTPUT_CAP_BYTES}, got {}",
                self.max_output_bytes
            )));
        }
        Ok(())
    }

    /// Computes a deterministic 64-bit hash over the normalized command fields.
    ///
    /// Uses length-prefixed FNV-1a framing across `(program.trim(), args, working_dir, env)`
    /// so distinct argument splits cannot collide via concatenation ambiguity.
    #[must_use]
    pub fn normalized_command_hash(&self) -> u64 {
        let mut hasher = Fnv1a64::new();
        hasher.write_len_prefixed(self.program.trim().as_bytes());

        let arg_count = u64::try_from(self.args.len()).unwrap_or(u64::MAX);
        hasher.write_bytes(&arg_count.to_le_bytes());
        for arg in &self.args {
            hasher.write_len_prefixed(arg.as_bytes());
        }

        match &self.working_dir {
            Some(cwd) => {
                hasher.write_bytes(&[1]);
                hasher.write_len_prefixed(cwd.trim().as_bytes());
            }
            None => hasher.write_bytes(&[0]),
        }

        let env_count = u64::try_from(self.env.len()).unwrap_or(u64::MAX);
        hasher.write_bytes(&env_count.to_le_bytes());
        for (key, value) in &self.env {
            hasher.write_len_prefixed(key.as_bytes());
            hasher.write_len_prefixed(value.as_bytes());
        }

        hasher.finish()
    }
}

impl fmt::Debug for TerminalCommandRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_args: Vec<String> = self
            .args
            .iter()
            .map(|arg| redact_sensitive_text(arg))
            .collect();
        f.debug_struct("TerminalCommandRequest")
            .field("program", &self.program)
            .field("args", &redacted_args)
            .field("working_dir", &self.working_dir)
            .field("env", &format!("[REDACTED ({} vars)]", self.env.len()))
            .field("timeout_ms", &self.timeout_ms)
            .field("max_output_bytes", &self.max_output_bytes)
            .field("trust", &self.trust)
            .finish()
    }
}

/// Captured output returned by a [`TerminalBackend`] execution.
///
/// [`fmt::Debug`] applies [`redact_sensitive_text`] to `stdout` and `stderr` to avoid
/// leaking credentials, bearer tokens, or cookies into debug logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalCommandResult {
    /// Captured standard output (bounded by [`TerminalCommandRequest::max_output_bytes`]).
    pub stdout: String,
    /// Captured standard error (bounded by [`TerminalCommandRequest::max_output_bytes`]).
    pub stderr: String,
    /// Process exit code (`0` indicates success).
    pub exit_code: i32,
    /// Whether `stdout` or `stderr` was truncated to enforce the output cap.
    #[serde(default)]
    pub truncated: bool,
}

impl TerminalCommandResult {
    /// Constructs a [`TerminalCommandResult`] while enforcing `max_output_bytes`
    /// (clamped to [`MAX_TERMINAL_OUTPUT_CAP_BYTES`]) across combined `stdout` + `stderr`.
    #[must_use]
    pub fn with_bounded_output(
        stdout: String,
        stderr: String,
        exit_code: i32,
        max_output_bytes: usize,
    ) -> Self {
        let cap = max_output_bytes.min(MAX_TERMINAL_OUTPUT_CAP_BYTES);
        let (stdout, stdout_truncated) = truncate_utf8_bytes(stdout, cap);
        let remaining = cap.saturating_sub(stdout.len());
        let (stderr, stderr_truncated) = truncate_utf8_bytes(stderr, remaining);
        Self {
            stdout,
            stderr,
            exit_code,
            truncated: stdout_truncated || stderr_truncated,
        }
    }
}

impl fmt::Debug for TerminalCommandResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TerminalCommandResult")
            .field("stdout", &redact_sensitive_text(&self.stdout))
            .field("stderr", &redact_sensitive_text(&self.stderr))
            .field("exit_code", &self.exit_code)
            .field("truncated", &self.truncated)
            .finish()
    }
}

/// Non-forgeable capability token proving explicit human approval for a specific
/// [`TerminalCommandRequest`] within a specific [`TabId`].
///
/// This type intentionally has private fields, no public constructor, and omits `Serialize`,
/// `Deserialize`, `Default`, and `Clone`. Callers can only mint a token via
/// [`mint_terminal_approval_from_human`] (or [`SandboxExecutionPolicy::mint_terminal_approval_from_human`])
/// when [`HandoffResolution::Approved`] is supplied for a non-untrusted command.
///
/// External code cannot forge a [`TerminalApprovalToken`] directly:
///
/// ```compile_fail
/// use browser_core::{TabId, TerminalApprovalToken};
///
/// let forged = TerminalApprovalToken {
///     tab_id: TabId(1),
///     command_hash: 0xdead_beef,
///     approved_by_human: true,
/// };
/// ```
///
/// External code cannot deserialize a [`TerminalApprovalToken`] from untrusted input:
///
/// ```compile_fail
/// use browser_core::TerminalApprovalToken;
///
/// let _forged: TerminalApprovalToken =
///     toml::from_str("tab_id = 1\ncommand_hash = 0\napproved_by_human = true").unwrap();
/// ```
#[derive(PartialEq, Eq)]
pub struct TerminalApprovalToken {
    tab_id: TabId,
    command_hash: u64,
    approved_by_human: bool,
}

impl TerminalApprovalToken {
    /// Returns the [`TabId`] to which this approval token is bound.
    #[must_use]
    pub const fn tab_id(&self) -> TabId {
        self.tab_id
    }

    /// Returns the normalized command hash to which this approval token is bound.
    #[must_use]
    pub const fn command_hash(&self) -> u64 {
        self.command_hash
    }

    /// Returns `true` if this token was minted from an explicit human approval.
    #[must_use]
    pub const fn is_human_approved(&self) -> bool {
        self.approved_by_human
    }

    /// Verifies that this token authorizes `request` for `tab_id`.
    ///
    /// # Errors
    /// Returns [`CoreError::TaintBlocked`] if the token was not human-approved, if `request`
    /// originates from [`TrustLevel::UntrustedWebContent`], or if `tab_id` / command hash do
    /// not match. Returns [`CoreError::ConfigError`] if `request` fails validation.
    pub fn verify(&self, tab_id: TabId, request: &TerminalCommandRequest) -> Result<(), CoreError> {
        request.validate()?;
        if !self.approved_by_human {
            return Err(CoreError::TaintBlocked(
                "terminal approval token is not human-approved".to_owned(),
            ));
        }
        if request.trust == TrustLevel::UntrustedWebContent {
            return Err(CoreError::TaintBlocked(
                "untrusted web content cannot execute terminal commands even with an approval token"
                    .to_owned(),
            ));
        }
        if self.tab_id != tab_id {
            return Err(CoreError::TaintBlocked(format!(
                "terminal approval token is bound to {:?}, not {:?}",
                self.tab_id, tab_id
            )));
        }
        let actual_hash = request.normalized_command_hash();
        if self.command_hash != actual_hash {
            return Err(CoreError::TaintBlocked(
                "terminal approval token does not match the normalized command hash".to_owned(),
            ));
        }
        Ok(())
    }
}

impl fmt::Debug for TerminalApprovalToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TerminalApprovalToken")
            .field("tab_id", &self.tab_id)
            .field("command_hash", &format!("0x{:016x}", self.command_hash))
            .field("approved_by_human", &self.approved_by_human)
            .finish()
    }
}

/// Desktop-gated native terminal execution trait.
///
/// Every call requires a non-forgeable [`TerminalApprovalToken`] bound to the exact
/// [`TerminalCommandRequest`] and [`TabId`]. Implementations must never be enabled on
/// [`DeviceFormFactor::Tablet`] or [`DeviceFormFactor::Phone`] targets.
pub trait TerminalBackend: Send + Sync {
    /// Executes `request` after verifying `approval` and returns bounded output.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the backend is disabled on the current device form factor,
    /// `approval` does not match `request`, `request` fails validation, or execution fails.
    fn execute_command(
        &self,
        request: &TerminalCommandRequest,
        approval: &TerminalApprovalToken,
    ) -> Result<TerminalCommandResult, CoreError>;
}

/// Fail-closed [`TerminalBackend`] for Tablet, Phone, or terminal-disabled deployments.
///
/// Unconditionally denies every command and directs callers to [`WasiSandbox`].
#[derive(Debug, Default, Clone, Copy)]
pub struct DisabledTerminalBackend;

impl TerminalBackend for DisabledTerminalBackend {
    fn execute_command(
        &self,
        _request: &TerminalCommandRequest,
        _approval: &TerminalApprovalToken,
    ) -> Result<TerminalCommandResult, CoreError> {
        Err(CoreError::TaintBlocked(
            "native terminal execution is disabled on this target; use WasiSandbox instead"
                .to_owned(),
        ))
    }
}

/// Policy-enforcing [`TerminalBackend`] wrapper that verifies [`DeviceFormFactor`],
/// [`SandboxExecutionPolicy`], [`TerminalApprovalToken`] binding, and output bounds before
/// and after delegating to an inner [`TerminalBackend`].
#[derive(Debug, Clone)]
pub struct PolicyCheckingTerminalBackend<B> {
    form_factor: DeviceFormFactor,
    policy: SandboxExecutionPolicy,
    inner: B,
}

impl<B: TerminalBackend> PolicyCheckingTerminalBackend<B> {
    /// Wraps an inner [`TerminalBackend`] with form-factor, taint, and approval-token checks.
    #[must_use]
    pub const fn new(
        form_factor: DeviceFormFactor,
        policy: SandboxExecutionPolicy,
        inner: B,
    ) -> Self {
        Self {
            form_factor,
            policy,
            inner,
        }
    }

    /// Executes `request` for `tab_id` only if form-factor policy, taint isolation, and
    /// `approval` verification all pass.
    ///
    /// # Errors
    /// Returns [`CoreError::TaintBlocked`] if policy denies execution or `approval` fails
    /// verification, or [`CoreError::ConfigError`] if `request` is invalid.
    pub fn execute_for_tab(
        &self,
        tab_id: TabId,
        request: &TerminalCommandRequest,
        approval: &TerminalApprovalToken,
    ) -> Result<TerminalCommandResult, CoreError> {
        request.validate()?;
        if let SandboxDecision::Deny { reason } =
            self.policy.evaluate_terminal(self.form_factor, request)?
        {
            return Err(CoreError::TaintBlocked(reason));
        }
        approval.verify(tab_id, request)?;
        let result = self.inner.execute_command(request, approval)?;
        Ok(TerminalCommandResult::with_bounded_output(
            result.stdout,
            result.stderr,
            result.exit_code,
            request.max_output_bytes,
        ))
    }
}

impl<B: TerminalBackend> TerminalBackend for PolicyCheckingTerminalBackend<B> {
    fn execute_command(
        &self,
        request: &TerminalCommandRequest,
        approval: &TerminalApprovalToken,
    ) -> Result<TerminalCommandResult, CoreError> {
        self.execute_for_tab(approval.tab_id(), request, approval)
    }
}

/// Mints a non-forgeable [`TerminalApprovalToken`] from an explicit [`HandoffResolution`].
///
/// Only succeeds when:
/// - `request.validate()` passes,
/// - `request.trust != TrustLevel::UntrustedWebContent` (untrusted web content can never mint a
///   terminal approval token), and
/// - `resolution` is [`HandoffResolution::Approved`].
///
/// # Errors
/// Returns [`CoreError::ConfigError`] if `request` is invalid, or [`CoreError::TaintBlocked`]
/// if `request.trust` is [`TrustLevel::UntrustedWebContent`] or `resolution` is not
/// [`HandoffResolution::Approved`].
pub fn mint_terminal_approval_from_human(
    resolution: &HandoffResolution,
    tab_id: TabId,
    request: &TerminalCommandRequest,
) -> Result<TerminalApprovalToken, CoreError> {
    request.validate()?;
    if request.trust == TrustLevel::UntrustedWebContent {
        return Err(CoreError::TaintBlocked(
            "cannot mint terminal approval token for untrusted web content".to_owned(),
        ));
    }
    match resolution {
        HandoffResolution::Approved => Ok(TerminalApprovalToken {
            tab_id,
            command_hash: request.normalized_command_hash(),
            approved_by_human: true,
        }),
        HandoffResolution::Denied { reason } => Err(CoreError::TaintBlocked(match reason {
            Some(msg) => format!("human operator denied terminal command: {msg}"),
            None => "human operator denied terminal command".to_owned(),
        })),
        HandoffResolution::Cancelled => Err(CoreError::TaintBlocked(
            "human operator cancelled terminal command approval".to_owned(),
        )),
    }
}

/// Fail-closed Pure-Rust policy evaluator governing [`SandboxTarget::WasiSandbox`] and
/// desktop-gated [`SandboxTarget::TerminalCommand`] boundaries.
///
/// # Security Invariants
///
/// - [`SandboxTarget::WasiSandbox`] is permitted across [`DeviceFormFactor::Desktop`],
///   [`DeviceFormFactor::Tablet`], and [`DeviceFormFactor::Phone`].
/// - [`SandboxTarget::TerminalCommand`] is **unconditionally denied** on
///   [`DeviceFormFactor::Tablet`] and [`DeviceFormFactor::Phone`], directing callers to
///   [`SandboxTarget::WasiSandbox`].
/// - [`TrustLevel::UntrustedWebContent`] is **always denied** for
///   [`SandboxTarget::TerminalCommand`], even when `strict == false`.
/// - [`TrustLevel::ExternalToolOutput`] **always requires human approval**
///   (`WaitingForHuman` + Zero-Token Sleep) before minting a [`TerminalApprovalToken`].
///
/// # Examples
///
/// ```
/// use browser_core::{
///     DeviceFormFactor, SandboxDecision, SandboxExecutionPolicy, SandboxTarget, TrustLevel,
/// };
///
/// let policy = SandboxExecutionPolicy::default();
/// assert_eq!(
///     policy.evaluate(
///         DeviceFormFactor::Phone,
///         SandboxTarget::WasiSandbox,
///         TrustLevel::ExternalToolOutput,
///     ),
///     SandboxDecision::Allow
/// );
/// assert!(matches!(
///     policy.evaluate(
///         DeviceFormFactor::Phone,
///         SandboxTarget::TerminalCommand,
///         TrustLevel::UserDirect,
///     ),
///     SandboxDecision::Deny { .. }
/// ));
/// assert!(matches!(
///     policy.evaluate(
///         DeviceFormFactor::Desktop,
///         SandboxTarget::TerminalCommand,
///         TrustLevel::UntrustedWebContent,
///     ),
///     SandboxDecision::Deny { .. }
/// ));
/// assert!(matches!(
///     policy.evaluate(
///         DeviceFormFactor::Desktop,
///         SandboxTarget::TerminalCommand,
///         TrustLevel::ExternalToolOutput,
///     ),
///     SandboxDecision::RequireHumanApproval { .. }
/// ));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxExecutionPolicy {
    strict: bool,
    allow_desktop_terminal: bool,
}

impl Default for SandboxExecutionPolicy {
    fn default() -> Self {
        Self {
            strict: true,
            allow_desktop_terminal: true,
        }
    }
}

impl SandboxExecutionPolicy {
    /// Creates a new [`SandboxExecutionPolicy`].
    ///
    /// Even with `strict = false`, fail-closed invariants remain enforced:
    /// `TerminalCommand` is unconditionally denied on Tablet/Phone and for
    /// [`TrustLevel::UntrustedWebContent`], and [`TrustLevel::ExternalToolOutput`] still
    /// requires human approval.
    #[must_use]
    pub const fn new(strict: bool) -> Self {
        Self {
            strict,
            allow_desktop_terminal: true,
        }
    }

    /// Configures whether native terminal commands are permitted on [`DeviceFormFactor::Desktop`].
    #[must_use]
    pub const fn with_desktop_terminal(mut self, enabled: bool) -> Self {
        self.allow_desktop_terminal = enabled;
        self
    }

    /// Returns whether the policy is operating in strict mode.
    #[must_use]
    pub const fn is_strict(&self) -> bool {
        self.strict
    }

    /// Returns whether desktop terminal execution is enabled by policy.
    #[must_use]
    pub const fn allows_desktop_terminal(&self) -> bool {
        self.allow_desktop_terminal
    }

    /// Evaluates whether `trust` may invoke `target` on `form_factor`.
    #[must_use]
    pub fn evaluate(
        &self,
        form_factor: DeviceFormFactor,
        target: SandboxTarget,
        trust: TrustLevel,
    ) -> SandboxDecision {
        match target {
            SandboxTarget::WasiSandbox => match form_factor {
                DeviceFormFactor::Desktop | DeviceFormFactor::Tablet | DeviceFormFactor::Phone => {
                    SandboxDecision::Allow
                }
            },
            SandboxTarget::TerminalCommand => {
                match form_factor {
                    DeviceFormFactor::Tablet | DeviceFormFactor::Phone => {
                        return SandboxDecision::Deny {
                            reason: "native terminal execution is unconditionally denied on tablet and phone devices; use WasiSandbox instead"
                                .to_owned(),
                        };
                    }
                    DeviceFormFactor::Desktop => {}
                }

                if !self.allow_desktop_terminal {
                    return SandboxDecision::Deny {
                        reason: "native terminal execution is disabled by policy; use WasiSandbox instead"
                            .to_owned(),
                    };
                }

                match trust {
                    TrustLevel::UntrustedWebContent => SandboxDecision::Deny {
                        reason: "untrusted web content is unconditionally denied from executing terminal commands"
                            .to_owned(),
                    },
                    TrustLevel::ExternalToolOutput => SandboxDecision::RequireHumanApproval {
                        reason: if self.strict {
                            "strict sandbox policy requires explicit human approval (WaitingForHuman / Zero-Token Sleep) before minting a TerminalApprovalToken for external tool output"
                                .to_owned()
                        } else {
                            "sandbox policy requires explicit human approval (WaitingForHuman / Zero-Token Sleep) before minting a TerminalApprovalToken for external tool output"
                                .to_owned()
                        },
                    },
                    TrustLevel::UserDirect | TrustLevel::TrustedSystem => SandboxDecision::Allow,
                }
            }
        }
    }

    /// Validates and evaluates a [`WasiExecutionRequest`] with its [`WasiResourceLimits`].
    ///
    /// Untrusted web content requesting capability-scoped virtual directory mounts requires
    /// human approval even inside WASI; pure compute WASI modules with no virtual directory
    /// mounts are allowed across Desktop, Tablet, and Phone.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `limits` or `request` fail validation.
    pub fn evaluate_wasi(
        &self,
        form_factor: DeviceFormFactor,
        request: &WasiExecutionRequest,
        limits: &WasiResourceLimits,
    ) -> Result<SandboxDecision, CoreError> {
        limits.validate()?;
        request.validate()?;
        if request.trust == TrustLevel::UntrustedWebContent
            && !limits.allowed_virtual_dirs.is_empty()
        {
            return Ok(SandboxDecision::RequireHumanApproval {
                reason: "untrusted web content requesting WASI virtual directory access requires human approval"
                    .to_owned(),
            });
        }
        Ok(self.evaluate(form_factor, SandboxTarget::WasiSandbox, request.trust))
    }

    /// Validates and evaluates a [`TerminalCommandRequest`] on `form_factor`.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `request` fails validation.
    pub fn evaluate_terminal(
        &self,
        form_factor: DeviceFormFactor,
        request: &TerminalCommandRequest,
    ) -> Result<SandboxDecision, CoreError> {
        request.validate()?;
        Ok(self.evaluate(form_factor, SandboxTarget::TerminalCommand, request.trust))
    }

    /// Mints a non-forgeable [`TerminalApprovalToken`] from an explicit [`HandoffResolution`].
    ///
    /// Delegates to [`mint_terminal_approval_from_human`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `request` is invalid, or [`CoreError::TaintBlocked`]
    /// if `request.trust` is [`TrustLevel::UntrustedWebContent`] or `resolution` is not
    /// [`HandoffResolution::Approved`].
    pub fn mint_terminal_approval_from_human(
        resolution: &HandoffResolution,
        tab_id: TabId,
        request: &TerminalCommandRequest,
    ) -> Result<TerminalApprovalToken, CoreError> {
        mint_terminal_approval_from_human(resolution, tab_id, request)
    }

    /// Enforces `form_factor` and desktop terminal policy before minting a
    /// [`TerminalApprovalToken`] from `resolution`.
    ///
    /// # Errors
    /// Returns [`CoreError::TaintBlocked`] if `form_factor` is not [`DeviceFormFactor::Desktop`],
    /// desktop terminal is disabled, `request.trust` is [`TrustLevel::UntrustedWebContent`], or
    /// `resolution` is not [`HandoffResolution::Approved`]. Returns [`CoreError::ConfigError`]
    /// if `request` is invalid.
    pub fn authorize_terminal_with_human(
        &self,
        form_factor: DeviceFormFactor,
        resolution: &HandoffResolution,
        tab_id: TabId,
        request: &TerminalCommandRequest,
    ) -> Result<TerminalApprovalToken, CoreError> {
        if let SandboxDecision::Deny { reason } = self.evaluate_terminal(form_factor, request)? {
            return Err(CoreError::TaintBlocked(reason));
        }
        mint_terminal_approval_from_human(resolution, tab_id, request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct EchoTerminalBackend;

    impl TerminalBackend for EchoTerminalBackend {
        fn execute_command(
            &self,
            request: &TerminalCommandRequest,
            approval: &TerminalApprovalToken,
        ) -> Result<TerminalCommandResult, CoreError> {
            approval.verify(approval.tab_id(), request)?;
            Ok(TerminalCommandResult::with_bounded_output(
                format!("ran {} {:?}", request.program, request.args),
                String::new(),
                0,
                request.max_output_bytes,
            ))
        }
    }

    struct OverBudgetWasiSandbox;

    impl WasiSandbox for OverBudgetWasiSandbox {
        fn execute_wasi(
            &self,
            _request: &WasiExecutionRequest,
            limits: &WasiResourceLimits,
        ) -> Result<WasiExecutionResult, CoreError> {
            Ok(WasiExecutionResult {
                stdout: "done".to_owned(),
                stderr: String::new(),
                exit_code: 0,
                fuel_consumed: limits.fuel_budget.saturating_add(1),
                truncated: false,
            })
        }
    }

    #[test]
    fn wasi_resource_limits_validates_bounds_and_virtual_dirs() {
        let default_limits = WasiResourceLimits::default();
        assert!(default_limits.validate().is_ok());
        assert!(default_limits.allowed_virtual_dirs.is_empty());

        let valid = WasiResourceLimits::new(
            1,
            1,
            1,
            vec![
                "/workspace".to_owned(),
                "/sandbox/input".to_owned(),
                "data/tmp".to_owned(),
            ],
        )
        .expect("valid limits should pass");
        assert_eq!(valid.allowed_virtual_dirs.len(), 3);

        // Zero and out-of-range numeric bounds must fail.
        assert!(WasiResourceLimits::new(0, 1024, 100, vec![]).is_err());
        assert!(WasiResourceLimits::new(MAX_WASI_FUEL_BUDGET + 1, 1024, 100, vec![]).is_err());
        assert!(WasiResourceLimits::new(100, 0, 100, vec![]).is_err());
        assert!(WasiResourceLimits::new(100, MAX_WASI_MEMORY_BYTES + 1, 100, vec![]).is_err());
        assert!(WasiResourceLimits::new(100, 1024, 0, vec![]).is_err());
        assert!(WasiResourceLimits::new(100, 1024, MAX_WASI_TIMEOUT_MS + 1, vec![]).is_err());

        // Exceeding virtual dir count cap must fail.
        let too_many: Vec<String> = (0..=MAX_WASI_VIRTUAL_DIRS)
            .map(|i| format!("/workspace/d{i}"))
            .collect();
        assert!(WasiResourceLimits::new(100, 1024, 100, too_many).is_err());

        // Host escapes, traversal, NUL bytes, and Windows/UNC paths must fail.
        let forbidden_dirs = [
            "",
            "   ",
            "/",
            "//server/share",
            "../etc",
            "/workspace/../etc/passwd",
            "/workspace\0/sub",
            "/workspace\n/etc",
            "\\windows\\system32",
            "C:/Users/alice",
            "~/.ssh",
            "/etc",
            "/etc/passwd",
            "/ETC/shadow",
            "/proc/self/environ",
            "/sys/kernel",
            "/dev/null",
            "/root",
            "/home/user",
            "/Users/alice",
            "/var/run/docker.sock",
            "/Windows/System32",
            "/System/Library",
            "file:///workspace",
        ];
        for bad in forbidden_dirs {
            let err = WasiResourceLimits::new(100, 1024, 100, vec![bad.to_owned()])
                .expect_err(&format!("virtual dir '{bad}' must be rejected"));
            assert!(matches!(err, CoreError::ConfigError(_)));
        }
    }

    #[test]
    fn wasi_request_defaults_to_untrusted_on_deserialization_and_redacts_debug() {
        let raw_toml = r#"
            module_id = "parser-v1"
            args = ["--mode=strict"]
            [env]
            API_TOKEN = "sk-live-super-secret-value"
        "#;
        let req: WasiExecutionRequest =
            toml::from_str(raw_toml).expect("WasiExecutionRequest should deserialize");
        assert_eq!(req.trust, TrustLevel::UntrustedWebContent);
        assert_eq!(req.module_id, "parser-v1");

        let dbg = format!("{req:?}");
        assert!(!dbg.contains("sk-live-super-secret-value"));
        assert!(!dbg.contains("API_TOKEN"));
        assert!(dbg.contains("[REDACTED (1 vars)]"));

        let res = WasiExecutionResult {
            stdout: "Authorization: Bearer secret-bearer-token-123".to_owned(),
            stderr: "password=my-secret-pass".to_owned(),
            exit_code: 0,
            fuel_consumed: 42,
            truncated: false,
        };
        let res_dbg = format!("{res:?}");
        assert!(!res_dbg.contains("secret-bearer-token-123"));
        assert!(!res_dbg.contains("my-secret-pass"));
    }

    #[test]
    fn noop_and_policy_checking_wasi_sandboxes_enforce_limits_and_taint() {
        let noop = NoopWasiSandbox;
        let limits = WasiResourceLimits::default();
        let req = WasiExecutionRequest::new("json-fmt", TrustLevel::ExternalToolOutput);

        let result = noop
            .execute_wasi(&req, &limits)
            .expect("noop sandbox should succeed");
        assert_eq!(result.exit_code, 0);
        assert_eq!(result.fuel_consumed, 1);

        // PolicyCheckingWasiSandbox allows WASI on Desktop, Tablet, and Phone.
        for form_factor in [
            DeviceFormFactor::Desktop,
            DeviceFormFactor::Tablet,
            DeviceFormFactor::Phone,
        ] {
            let sandbox = PolicyCheckingWasiSandbox::with_noop(
                form_factor,
                SandboxExecutionPolicy::default(),
            );
            let out = sandbox
                .execute_wasi(&req, &limits)
                .expect("WASI must be permitted on all form factors");
            assert_eq!(out.exit_code, 0);
        }

        // Untrusted web content requesting virtual directory mounts pauses for human approval.
        let untrusted_req =
            WasiExecutionRequest::new("untrusted-wasm", TrustLevel::UntrustedWebContent);
        let dir_limits =
            WasiResourceLimits::new(10_000, 1024 * 1024, 1_000, vec!["/workspace".into()])
                .expect("valid dir limits");
        let phone_sandbox = PolicyCheckingWasiSandbox::with_noop(
            DeviceFormFactor::Phone,
            SandboxExecutionPolicy::default(),
        );
        assert_eq!(
            phone_sandbox.execute_wasi(&untrusted_req, &dir_limits),
            Err(CoreError::WaitingForHuman)
        );
        // Without virtual dir mounts, untrusted WASI compute is isolated and allowed.
        assert!(phone_sandbox.execute_wasi(&untrusted_req, &limits).is_ok());

        // Backend reporting fuel > fuel_budget fails closed.
        let over_budget = PolicyCheckingWasiSandbox::new(
            DeviceFormFactor::Desktop,
            SandboxExecutionPolicy::default(),
            OverBudgetWasiSandbox,
        );
        assert!(matches!(
            over_budget.execute_wasi(&req, &limits),
            Err(CoreError::TaintBlocked(_))
        ));
    }

    #[test]
    fn sandbox_policy_denies_terminal_on_tablet_and_phone_and_enforces_taint() {
        for strict in [true, false] {
            let policy = SandboxExecutionPolicy::new(strict);

            // WASI allowed on all form factors and trust levels.
            for form_factor in [
                DeviceFormFactor::Desktop,
                DeviceFormFactor::Tablet,
                DeviceFormFactor::Phone,
            ] {
                for trust in [
                    TrustLevel::UntrustedWebContent,
                    TrustLevel::ExternalToolOutput,
                    TrustLevel::UserDirect,
                    TrustLevel::TrustedSystem,
                ] {
                    assert_eq!(
                        policy.evaluate(form_factor, SandboxTarget::WasiSandbox, trust),
                        SandboxDecision::Allow
                    );
                }
            }

            // Terminal unconditionally denied on Tablet and Phone even for UserDirect/TrustedSystem.
            for mobile in [DeviceFormFactor::Tablet, DeviceFormFactor::Phone] {
                for trust in [
                    TrustLevel::UntrustedWebContent,
                    TrustLevel::ExternalToolOutput,
                    TrustLevel::UserDirect,
                    TrustLevel::TrustedSystem,
                ] {
                    match policy.evaluate(mobile, SandboxTarget::TerminalCommand, trust) {
                        SandboxDecision::Deny { reason } => {
                            assert!(reason.contains("WasiSandbox"));
                        }
                        other => panic!("expected Deny on {mobile:?}/{trust:?}, got {other:?}"),
                    }
                }
            }

            // Desktop terminal: UntrustedWebContent is ALWAYS denied even when strict = false.
            assert!(matches!(
                policy.evaluate(
                    DeviceFormFactor::Desktop,
                    SandboxTarget::TerminalCommand,
                    TrustLevel::UntrustedWebContent,
                ),
                SandboxDecision::Deny { .. }
            ));

            // Desktop terminal: ExternalToolOutput ALWAYS requires human approval.
            assert!(matches!(
                policy.evaluate(
                    DeviceFormFactor::Desktop,
                    SandboxTarget::TerminalCommand,
                    TrustLevel::ExternalToolOutput,
                ),
                SandboxDecision::RequireHumanApproval { .. }
            ));

            // Desktop terminal: UserDirect and TrustedSystem are allowed by policy.
            assert_eq!(
                policy.evaluate(
                    DeviceFormFactor::Desktop,
                    SandboxTarget::TerminalCommand,
                    TrustLevel::UserDirect,
                ),
                SandboxDecision::Allow
            );
            assert_eq!(
                policy.evaluate(
                    DeviceFormFactor::Desktop,
                    SandboxTarget::TerminalCommand,
                    TrustLevel::TrustedSystem,
                ),
                SandboxDecision::Allow
            );
        }

        // Explicitly disabling desktop terminal denies Desktop too.
        let disabled = SandboxExecutionPolicy::default().with_desktop_terminal(false);
        assert!(!disabled.allows_desktop_terminal());
        assert!(matches!(
            disabled.evaluate(
                DeviceFormFactor::Desktop,
                SandboxTarget::TerminalCommand,
                TrustLevel::UserDirect,
            ),
            SandboxDecision::Deny { .. }
        ));
    }

    #[test]
    fn terminal_approval_token_minting_and_binding_verification() {
        let req = TerminalCommandRequest::new(
            "cargo",
            vec![
                "test".to_owned(),
                "-p".to_owned(),
                "browser-core".to_owned(),
            ],
            TrustLevel::ExternalToolOutput,
        );
        let tab = TabId(7);

        // Denied and Cancelled resolutions must never mint a token.
        assert!(matches!(
            mint_terminal_approval_from_human(
                &HandoffResolution::Denied {
                    reason: Some("nope".to_owned()),
                },
                tab,
                &req,
            ),
            Err(CoreError::TaintBlocked(_))
        ));
        assert!(matches!(
            mint_terminal_approval_from_human(&HandoffResolution::Cancelled, tab, &req),
            Err(CoreError::TaintBlocked(_))
        ));

        // UntrustedWebContent must NEVER mint a token even when HandoffResolution::Approved is passed.
        let untrusted_req = TerminalCommandRequest::new(
            "rm",
            vec!["-rf".to_owned(), "/".to_owned()],
            TrustLevel::UntrustedWebContent,
        );
        assert!(matches!(
            mint_terminal_approval_from_human(&HandoffResolution::Approved, tab, &untrusted_req),
            Err(CoreError::TaintBlocked(_))
        ));

        // Approved resolution mints a token bound to tab + normalized command hash.
        let token = mint_terminal_approval_from_human(&HandoffResolution::Approved, tab, &req)
            .expect("approved resolution should mint token");
        assert_eq!(token.tab_id(), tab);
        assert_eq!(token.command_hash(), req.normalized_command_hash());
        assert!(token.is_human_approved());
        assert!(token.verify(tab, &req).is_ok());

        // Mismatched TabId fails verification.
        assert!(matches!(
            token.verify(TabId(8), &req),
            Err(CoreError::TaintBlocked(_))
        ));

        // Mutated command args fail verification.
        let mutated = TerminalCommandRequest::new(
            "cargo",
            vec!["test".to_owned(), "--all-features".to_owned()],
            TrustLevel::ExternalToolOutput,
        );
        assert!(matches!(
            token.verify(tab, &mutated),
            Err(CoreError::TaintBlocked(_))
        ));

        // Length-prefixed hash prevents argument split collisions.
        let split_a = TerminalCommandRequest::new(
            "echo",
            vec!["a b".to_owned(), "c".to_owned()],
            TrustLevel::UserDirect,
        );
        let split_b = TerminalCommandRequest::new(
            "echo",
            vec!["a".to_owned(), "b c".to_owned()],
            TrustLevel::UserDirect,
        );
        assert_ne!(
            split_a.normalized_command_hash(),
            split_b.normalized_command_hash()
        );
    }

    #[test]
    fn terminal_request_defaults_redaction_and_bounded_output() {
        let raw_toml = r#"
            program = "curl"
            args = ["-H", "Authorization: Bearer super-secret-tok"]
            [env]
            SECRET_KEY = "top-secret-env-val"
        "#;
        let req: TerminalCommandRequest =
            toml::from_str(raw_toml).expect("TerminalCommandRequest should deserialize");
        assert_eq!(req.trust, TrustLevel::UntrustedWebContent);

        let dbg = format!("{req:?}");
        assert!(!dbg.contains("super-secret-tok"));
        assert!(!dbg.contains("top-secret-env-val"));
        assert!(dbg.contains("[REDACTED (1 vars)]"));

        // Bounded output enforces UTF-8 char boundaries and redacts Debug.
        let bounded = TerminalCommandResult::with_bounded_output(
            "héllo world".to_owned(),
            "token=secret-stderr-val".to_owned(),
            0,
            8,
        );
        assert!(bounded.truncated);
        assert!(bounded.stdout.len() + bounded.stderr.len() <= 8);
        assert!(bounded.stdout.is_char_boundary(bounded.stdout.len()));

        let sensitive = TerminalCommandResult::with_bounded_output(
            "Bearer my-very-secret-jwt".to_owned(),
            "password=hunter2".to_owned(),
            1,
            1024,
        );
        let res_dbg = format!("{sensitive:?}");
        assert!(!res_dbg.contains("my-very-secret-jwt"));
        assert!(!res_dbg.contains("hunter2"));
    }

    #[test]
    fn policy_checking_terminal_backend_and_disabled_backend() {
        let tab = TabId(1);
        let req = TerminalCommandRequest::new(
            "git",
            vec!["status".to_owned()],
            TrustLevel::ExternalToolOutput,
        );
        let token = SandboxExecutionPolicy::mint_terminal_approval_from_human(
            &HandoffResolution::Approved,
            tab,
            &req,
        )
        .expect("token minted");

        let desktop_backend = PolicyCheckingTerminalBackend::new(
            DeviceFormFactor::Desktop,
            SandboxExecutionPolicy::default(),
            EchoTerminalBackend,
        );
        let output = desktop_backend
            .execute_for_tab(tab, &req, &token)
            .expect("desktop terminal with valid token should succeed");
        assert_eq!(output.exit_code, 0);
        assert!(output.stdout.contains("ran git"));

        let phone_backend = PolicyCheckingTerminalBackend::new(
            DeviceFormFactor::Phone,
            SandboxExecutionPolicy::default(),
            EchoTerminalBackend,
        );
        assert!(matches!(
            phone_backend.execute_for_tab(tab, &req, &token),
            Err(CoreError::TaintBlocked(_))
        ));

        let disabled = DisabledTerminalBackend;
        assert!(matches!(
            disabled.execute_command(&req, &token),
            Err(CoreError::TaintBlocked(_))
        ));
    }
}
