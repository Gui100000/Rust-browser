use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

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

/// Zero-dependency Pure-Rust FIPS 180-4 SHA-256 incremental hasher.
pub(crate) struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buffer_len: usize,
    total_len: u64,
}

impl Sha256 {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    const INIT_STATE: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    pub(crate) const fn new() -> Self {
        Self {
            state: Self::INIT_STATE,
            buffer: [0u8; 64],
            buffer_len: 0,
            total_len: 0,
        }
    }

    pub(crate) fn update(&mut self, mut bytes: &[u8]) {
        self.total_len = self
            .total_len
            .wrapping_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));

        if self.buffer_len > 0 {
            let take = (64 - self.buffer_len).min(bytes.len());
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&bytes[..take]);
            self.buffer_len += take;
            bytes = &bytes[take..];
            if self.buffer_len == 64 {
                let block = self.buffer;
                Self::compress(&mut self.state, &block);
                self.buffer_len = 0;
            }
        }

        let (chunks, remainder) = bytes.as_chunks::<64>();
        for block in chunks {
            Self::compress(&mut self.state, block);
        }

        if !remainder.is_empty() {
            self.buffer[..remainder.len()].copy_from_slice(remainder);
            self.buffer_len = remainder.len();
        }
    }

    fn write_len_prefixed(&mut self, bytes: &[u8]) {
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.update(&len.to_le_bytes());
        self.update(bytes);
    }

    pub(crate) fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;

        if self.buffer_len > 56 {
            self.buffer[self.buffer_len..64].fill(0);
            let block = self.buffer;
            Self::compress(&mut self.state, &block);
            self.buffer_len = 0;
        }

        self.buffer[self.buffer_len..56].fill(0);
        self.buffer[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buffer;
        Self::compress(&mut self.state, &block);

        let mut digest = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            digest[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        digest
    }

    #[cfg(test)]
    pub(crate) fn digest(bytes: &[u8]) -> [u8; 32] {
        let mut hasher = Self::new();
        hasher.update(bytes);
        hasher.finalize()
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, word_bytes) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word_bytes);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for (&k, &word) in Self::K.iter().zip(&w) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k)
                .wrapping_add(word);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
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
