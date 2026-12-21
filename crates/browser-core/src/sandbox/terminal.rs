use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::Digest;

use super::policy::{SandboxDecision, SandboxExecutionPolicy};
use super::{default_untrusted_trust, reject_nul_bytes, truncate_utf8_bytes};
use crate::audit::redact_sensitive_text;
use crate::device::DeviceFormFactor;
use crate::error::CoreError;
use crate::handoff::HandoffResolution;
use crate::tab::TabId;
use crate::taint::TrustLevel;

/// Default wall-clock timeout (30 seconds) for a desktop terminal command.
pub const DEFAULT_TERMINAL_TIMEOUT_MS: u64 = 30_000;

/// Maximum permitted wall-clock timeout (5 minutes) for a desktop terminal command.
pub const MAX_TERMINAL_TIMEOUT_MS: u64 = 300_000;

/// Default maximum captured output size (64 KiB) for a desktop terminal command.
pub const DEFAULT_TERMINAL_OUTPUT_CAP_BYTES: usize = 64 * 1024;

/// Hard upper bound on captured output size (1 MiB) for a desktop terminal command.
pub const MAX_TERMINAL_OUTPUT_CAP_BYTES: usize = 1024 * 1024;

const fn default_terminal_timeout_ms() -> u64 {
    DEFAULT_TERMINAL_TIMEOUT_MS
}

const fn default_terminal_output_cap_bytes() -> usize {
    DEFAULT_TERMINAL_OUTPUT_CAP_BYTES
}

/// Pure-Rust FIPS 180-4 SHA-256 incremental hasher backed by `sha2::Sha256`.
pub(crate) struct Sha256(sha2::Sha256);

impl Sha256 {
    pub(crate) fn new() -> Self {
        Self(sha2::Sha256::new())
    }

    pub(crate) fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    fn write_len_prefixed(&mut self, bytes: &[u8]) {
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.update(&len.to_le_bytes());
        self.update(bytes);
    }

    pub(crate) fn finalize(self) -> [u8; 32] {
        self.0.finalize().into()
    }

    #[cfg(test)]
    pub(crate) fn digest(bytes: &[u8]) -> [u8; 32] {
        sha2::Sha256::digest(bytes).into()
    }
}

/// Formats a 32-byte SHA-256 digest as a lowercase 64-character hexadecimal string.
#[must_use]
pub fn format_sha256_hex(digest: &[u8; 32]) -> String {
    use std::fmt::Write;
    let mut hex = String::with_capacity(64);
    for byte in digest {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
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

    /// Computes a deterministic 256-bit FIPS 180-4 SHA-256 digest over the normalized command
    /// fields.
    ///
    /// Uses length-prefixed framing across `(program.trim(), args, working_dir, env)` so distinct
    /// argument splits cannot collide via concatenation ambiguity.
    #[must_use]
    pub fn normalized_command_digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.write_len_prefixed(self.program.trim().as_bytes());

        let arg_count = u64::try_from(self.args.len()).unwrap_or(u64::MAX);
        hasher.update(&arg_count.to_le_bytes());
        for arg in &self.args {
            hasher.write_len_prefixed(arg.as_bytes());
        }

        match &self.working_dir {
            Some(cwd) => {
                hasher.update(&[1]);
                hasher.write_len_prefixed(cwd.trim().as_bytes());
            }
            None => hasher.update(&[0]),
        }

        let env_count = u64::try_from(self.env.len()).unwrap_or(u64::MAX);
        hasher.update(&env_count.to_le_bytes());
        for (key, value) in &self.env {
            hasher.write_len_prefixed(key.as_bytes());
            hasher.write_len_prefixed(value.as_bytes());
        }

        hasher.finalize()
    }

    /// Computes [`Self::normalized_command_digest`] formatted as a lowercase 64-character
    /// hexadecimal string for human approval prompts and audit logs.
    #[must_use]
    pub fn normalized_command_digest_hex(&self) -> String {
        format_sha256_hex(&self.normalized_command_digest())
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
///     command_digest: [0u8; 32],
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
///     toml::from_str("tab_id = 1\ncommand_digest = []\napproved_by_human = true").unwrap();
/// ```
#[derive(PartialEq, Eq)]
pub struct TerminalApprovalToken {
    tab_id: TabId,
    command_digest: [u8; 32],
    approved_by_human: bool,
}

impl TerminalApprovalToken {
    /// Returns the [`TabId`] to which this approval token is bound.
    #[must_use]
    pub const fn tab_id(&self) -> TabId {
        self.tab_id
    }

    /// Returns the 256-bit SHA-256 normalized command digest to which this approval token is bound.
    #[must_use]
    pub const fn command_digest(&self) -> [u8; 32] {
        self.command_digest
    }

    /// Returns [`Self::command_digest`] formatted as a lowercase 64-character hexadecimal string.
    #[must_use]
    pub fn command_digest_hex(&self) -> String {
        format_sha256_hex(&self.command_digest)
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
    /// originates from [`TrustLevel::UntrustedWebContent`], or if `tab_id` / command digest do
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
        let actual_digest = request.normalized_command_digest();
        if self.command_digest != actual_digest {
            return Err(CoreError::TaintBlocked(
                "terminal approval token does not match the normalized command digest".to_owned(),
            ));
        }
        Ok(())
    }
}

impl fmt::Debug for TerminalApprovalToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TerminalApprovalToken")
            .field("tab_id", &self.tab_id)
            .field("command_digest", &self.command_digest_hex())
            .field("approved_by_human", &self.approved_by_human)
            .finish()
    }
}

/// Desktop-gated native terminal execution trait.
///
/// Every call consumes a non-forgeable, single-use [`TerminalApprovalToken`] bound to the exact
/// [`TerminalCommandRequest`] and caller-supplied [`TabId`]. Implementations must never be enabled
/// on [`DeviceFormFactor::Tablet`] or [`DeviceFormFactor::Phone`] targets.
pub trait TerminalBackend: Send + Sync {
    /// Executes `request` for `tab_id` after verifying and consuming `approval`, returning bounded
    /// output.
    ///
    /// Linear move semantics prevent replaying the same [`TerminalApprovalToken`] across multiple
    /// executions at compile time:
    ///
    /// ```compile_fail
    /// use browser_core::{
    ///     DisabledTerminalBackend, HandoffResolution, TabId, TerminalBackend,
    ///     TerminalCommandRequest, TrustLevel, mint_terminal_approval_from_human,
    /// };
    ///
    /// let req = TerminalCommandRequest::new("echo", vec!["hi".into()], TrustLevel::UserDirect);
    /// let token =
    ///     mint_terminal_approval_from_human(&HandoffResolution::Approved, TabId(1), &req).unwrap();
    /// let backend = DisabledTerminalBackend;
    /// let _ = backend.execute_command(TabId(1), &req, token);
    /// let _ = backend.execute_command(TabId(1), &req, token);
    /// ```
    ///
    /// # Errors
    /// Returns [`CoreError`] if the backend is disabled on the current device form factor,
    /// `approval` does not match `tab_id` or `request`, `request` fails validation, or execution
    /// fails.
    fn execute_command(
        &self,
        tab_id: TabId,
        request: &TerminalCommandRequest,
        approval: TerminalApprovalToken,
    ) -> Result<TerminalCommandResult, CoreError>;
}

/// Fail-closed [`TerminalBackend`] for Tablet, Phone, or terminal-disabled deployments.
///
/// Unconditionally denies every command and directs callers to [`super::WasiSandbox`].
#[derive(Debug, Default, Clone, Copy)]
pub struct DisabledTerminalBackend;

impl TerminalBackend for DisabledTerminalBackend {
    fn execute_command(
        &self,
        _tab_id: TabId,
        _request: &TerminalCommandRequest,
        _approval: TerminalApprovalToken,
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
    /// `approval` verification all pass, consuming `approval` by value.
    ///
    /// # Errors
    /// Returns [`CoreError::TaintBlocked`] if policy denies execution or `approval` fails
    /// verification, or [`CoreError::ConfigError`] if `request` is invalid.
    pub fn execute_for_tab(
        &self,
        tab_id: TabId,
        request: &TerminalCommandRequest,
        approval: TerminalApprovalToken,
    ) -> Result<TerminalCommandResult, CoreError> {
        request.validate()?;
        if let SandboxDecision::Deny { reason } =
            self.policy.evaluate_terminal(self.form_factor, request)?
        {
            return Err(CoreError::TaintBlocked(reason));
        }
        approval.verify(tab_id, request)?;
        let result = self.inner.execute_command(tab_id, request, approval)?;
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
        tab_id: TabId,
        request: &TerminalCommandRequest,
        approval: TerminalApprovalToken,
    ) -> Result<TerminalCommandResult, CoreError> {
        self.execute_for_tab(tab_id, request, approval)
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
            command_digest: request.normalized_command_digest(),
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
