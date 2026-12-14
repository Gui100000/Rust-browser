use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use super::policy::{SandboxDecision, SandboxExecutionPolicy};
use super::{default_untrusted_trust, reject_nul_bytes, validate_virtual_dir};
use crate::audit::redact_sensitive_text;
use crate::device::DeviceFormFactor;
use crate::error::CoreError;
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

const fn default_wasi_fuel_budget() -> u64 {
    DEFAULT_WASI_FUEL_BUDGET
}

const fn default_wasi_memory_bytes() -> usize {
    DEFAULT_WASI_MEMORY_BYTES
}

const fn default_wasi_timeout_ms() -> u64 {
    DEFAULT_WASI_TIMEOUT_MS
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
