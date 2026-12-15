//! Desktop-gated OS terminal runner implementing [`browser_core::TerminalBackend`].
//!
//! This module is compiled **only** when the `desktop-profiles` Cargo feature is enabled so
//! `--no-default-features` mobile/tablet builds (Android/iOS) contain zero OS process-spawning
//! code paths.
//!
//! # Security Invariants
//!
//! - **Fail-closed HITL verification:** Every call to [`TerminalBackend::execute_command`]
//!   re-validates the [`TerminalCommandRequest`] and verifies the non-forgeable
//!   [`TerminalApprovalToken`] before touching the OS process API.
//! - **Direct `argv` execution (no shell interpolation):** Commands are spawned directly via
//!   [`std::process::Command::new`] and [`std::process::Command::args`] — never via `sh -c` or
//!   `cmd /C`.
//! - **Strict environment scrubbing:** Child processes always start with
//!   [`std::process::Command::env_clear`] so BYOK API keys, vault secrets, and ambient
//!   credentials are never inherited. Only keys explicitly listed in
//!   [`DesktopTerminalRunnerConfig::allowed_env_keys`] are forwarded.
//! - **Canonicalized working-directory confinement:** Working directories are canonicalized
//!   with [`std::fs::canonicalize`] and verified to reside inside one of
//!   [`DesktopTerminalRunnerConfig::allowed_working_dirs`], rejecting `..` traversal and
//!   symlinks that escape the allowlist.
//! - **Bounded output & wall-clock timeouts:** Concurrent bounded reader threads cap `stdout`
//!   and `stderr` without unbounded memory growth, and children exceeding the configured
//!   wall-clock deadline are forcefully terminated and reaped.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use browser_core::{
    CoreError, DEFAULT_TERMINAL_OUTPUT_CAP_BYTES, DEFAULT_TERMINAL_TIMEOUT_MS,
    MAX_TERMINAL_OUTPUT_CAP_BYTES, MAX_TERMINAL_TIMEOUT_MS, TabId, TerminalApprovalToken,
    TerminalBackend, TerminalCommandRequest, TerminalCommandResult,
};
use serde::{Deserialize, Serialize};

/// Poll interval used when waiting for a child process with a wall-clock timeout.
const TIMEOUT_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Fixed chunk size used by bounded stdout/stderr reader threads.
const STREAM_READ_CHUNK_BYTES: usize = 4096;

/// Configuration governing a desktop-only [`DesktopOsTerminalRunner`].
///
/// Defaults fail closed on both filesystem scope (`allowed_working_dirs = []`) and environment
/// inheritance (`allowed_env_keys = []`), ensuring callers explicitly opt into allowed
/// directories and environment keys before spawning any OS process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopTerminalRunnerConfig {
    /// Allowlisted working directories in which child processes are permitted to execute.
    ///
    /// Every entry must exist on disk and be a directory. At runtime, requested working
    /// directories are canonicalized and must stay inside at least one entry in this list.
    pub allowed_working_dirs: Vec<PathBuf>,
    /// Optional exact-match allowlist of permitted executable program names or paths.
    ///
    /// When `None`, any validated program name is allowed. When `Some(list)`, only programs
    /// matching an entry in `list` are permitted (`Some(vec![])` denies all programs).
    pub allowed_programs: Option<Vec<String>>,
    /// Strict environment variable key allowlist.
    ///
    /// Child processes always start with [`Command::env_clear`]. Only keys listed here may be
    /// inherited from the ambient process environment or supplied via
    /// [`TerminalCommandRequest::env`].
    pub allowed_env_keys: Vec<String>,
    /// Maximum number of `stdout` bytes captured per execution
    /// (`1..=MAX_TERMINAL_OUTPUT_CAP_BYTES`).
    pub max_stdout_bytes: usize,
    /// Maximum number of `stderr` bytes captured per execution
    /// (`1..=MAX_TERMINAL_OUTPUT_CAP_BYTES`).
    pub max_stderr_bytes: usize,
    /// Maximum wall-clock execution timeout in milliseconds (`1..=MAX_TERMINAL_TIMEOUT_MS`).
    pub max_timeout_ms: u64,
}

impl Default for DesktopTerminalRunnerConfig {
    fn default() -> Self {
        Self {
            allowed_working_dirs: Vec::new(),
            allowed_programs: None,
            allowed_env_keys: Vec::new(),
            max_stdout_bytes: DEFAULT_TERMINAL_OUTPUT_CAP_BYTES,
            max_stderr_bytes: DEFAULT_TERMINAL_OUTPUT_CAP_BYTES,
            max_timeout_ms: DEFAULT_TERMINAL_TIMEOUT_MS,
        }
    }
}

impl DesktopTerminalRunnerConfig {
    /// Creates a [`DesktopTerminalRunnerConfig`] scoped to a single allowed working directory
    /// with safe default output caps, timeout, and empty environment allowlist.
    #[must_use]
    pub fn with_working_dir(dir: impl Into<PathBuf>) -> Self {
        Self {
            allowed_working_dirs: vec![dir.into()],
            ..Self::default()
        }
    }

    /// Validates all runner bounds, allowlist entries, and working directory paths.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `allowed_working_dirs` is empty or contains
    /// nonexistent/non-directory paths, if any resource cap is out of bounds, or if allowlist
    /// entries are empty or contain NUL/control characters.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.allowed_working_dirs.is_empty() {
            return Err(CoreError::ConfigError(
                "desktop terminal allowed_working_dirs must contain at least one directory"
                    .to_owned(),
            ));
        }
        for dir in &self.allowed_working_dirs {
            if dir
                .components()
                .any(|component| matches!(component, Component::ParentDir))
            {
                return Err(CoreError::ConfigError(
                    "desktop terminal allowed working directory must not contain '..' parent directory traversal"
                        .to_owned(),
                ));
            }
            if let Some(raw) = dir.to_str()
                && raw.chars().any(|ch| {
                    ch.is_control()
                        || matches!(
                            ch,
                            '\u{061C}'
                                | '\u{200E}'
                                | '\u{200F}'
                                | '\u{202A}'..='\u{202E}'
                                | '\u{2066}'..='\u{2069}'
                        )
                })
            {
                return Err(CoreError::ConfigError(
                    "desktop terminal allowed working directory must not contain control or bidirectional override characters"
                        .to_owned(),
                ));
            }
            let meta = std::fs::metadata(dir).map_err(|err| {
                CoreError::ConfigError(format!(
                    "desktop terminal allowed working directory `{}` is not accessible: {err}",
                    dir.display()
                ))
            })?;
            if !meta.is_dir() {
                return Err(CoreError::ConfigError(format!(
                    "desktop terminal allowed working directory `{}` is not a directory",
                    dir.display()
                )));
            }
        }

        if let Some(ref programs) = self.allowed_programs {
            for program in programs {
                if program.trim().is_empty() {
                    return Err(CoreError::ConfigError(
                        "desktop terminal allowed_programs entry must not be empty".to_owned(),
                    ));
                }
                if program.contains('\0') || program.chars().any(char::is_control) {
                    return Err(CoreError::ConfigError(
                        "desktop terminal allowed_programs entry must not contain NUL or control characters"
                            .to_owned(),
                    ));
                }
            }
        }

        for key in &self.allowed_env_keys {
            if key.is_empty() || key.contains('\0') || key.contains('=') {
                return Err(CoreError::ConfigError(format!(
                    "desktop terminal allowed_env_keys contains invalid key `{key}`"
                )));
            }
        }

        if self.max_stdout_bytes == 0 || self.max_stdout_bytes > MAX_TERMINAL_OUTPUT_CAP_BYTES {
            return Err(CoreError::ConfigError(format!(
                "desktop terminal max_stdout_bytes must be within 1..={MAX_TERMINAL_OUTPUT_CAP_BYTES}, got {}",
                self.max_stdout_bytes
            )));
        }
        if self.max_stderr_bytes == 0 || self.max_stderr_bytes > MAX_TERMINAL_OUTPUT_CAP_BYTES {
            return Err(CoreError::ConfigError(format!(
                "desktop terminal max_stderr_bytes must be within 1..={MAX_TERMINAL_OUTPUT_CAP_BYTES}, got {}",
                self.max_stderr_bytes
            )));
        }
        if self.max_timeout_ms == 0 || self.max_timeout_ms > MAX_TERMINAL_TIMEOUT_MS {
            return Err(CoreError::ConfigError(format!(
                "desktop terminal max_timeout_ms must be within 1..={MAX_TERMINAL_TIMEOUT_MS}, got {}",
                self.max_timeout_ms
            )));
        }

        Ok(())
    }
}

/// Concrete desktop-only [`TerminalBackend`] that spawns approved OS processes directly via
/// [`std::process::Command`] without shell interpolation.
///
/// Gated behind the `desktop-profiles` Cargo feature so mobile/tablet `--no-default-features`
/// builds compile out all native process execution.
#[derive(Debug, Clone)]
pub struct DesktopOsTerminalRunner {
    config: DesktopTerminalRunnerConfig,
    canonical_working_dirs: Vec<PathBuf>,
    allowed_env_set: BTreeSet<String>,
}

impl DesktopOsTerminalRunner {
    /// Constructs and validates a [`DesktopOsTerminalRunner`] from `config`, canonicalizing
    /// all configured [`DesktopTerminalRunnerConfig::allowed_working_dirs`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `config` fails validation or any allowed working
    /// directory cannot be canonicalized.
    pub fn new(config: DesktopTerminalRunnerConfig) -> Result<Self, CoreError> {
        config.validate()?;
        let mut canonical_working_dirs = Vec::with_capacity(config.allowed_working_dirs.len());
        for dir in &config.allowed_working_dirs {
            let canonical = std::fs::canonicalize(dir).map_err(|err| {
                CoreError::ConfigError(format!(
                    "failed to canonicalize desktop terminal working directory `{}`: {err}",
                    dir.display()
                ))
            })?;
            canonical_working_dirs.push(canonical);
        }
        let allowed_env_set: BTreeSet<String> = config.allowed_env_keys.iter().cloned().collect();
        Ok(Self {
            config,
            canonical_working_dirs,
            allowed_env_set,
        })
    }

    /// Returns the active [`DesktopTerminalRunnerConfig`].
    #[must_use]
    pub const fn config(&self) -> &DesktopTerminalRunnerConfig {
        &self.config
    }

    /// Returns the canonicalized allowlisted working directories enforced by this runner.
    #[must_use]
    pub fn canonical_working_dirs(&self) -> &[PathBuf] {
        &self.canonical_working_dirs
    }

    fn verify_program_allowed(&self, program: &str) -> Result<(), CoreError> {
        if let Some(ref allowed) = self.config.allowed_programs
            && !allowed.iter().any(|entry| entry.trim() == program)
        {
            return Err(CoreError::TaintBlocked(format!(
                "terminal program `{program}` is not in the desktop terminal allowlist"
            )));
        }
        Ok(())
    }

    fn resolve_and_verify_working_dir(
        &self,
        requested: Option<&str>,
    ) -> Result<PathBuf, CoreError> {
        let Some(raw_dir) = requested else {
            return self.canonical_working_dirs.first().cloned().ok_or_else(|| {
                CoreError::TaintBlocked(
                    "desktop terminal runner has no allowed working directories".to_owned(),
                )
            });
        };

        let raw_path = Path::new(raw_dir);
        if raw_path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        {
            return Err(CoreError::TaintBlocked(
                "terminal working_dir must not contain '..' parent directory traversal".to_owned(),
            ));
        }

        let candidate = if raw_path.is_absolute() {
            raw_path.to_path_buf()
        } else {
            self.canonical_working_dirs[0].join(raw_path)
        };

        let canonical = std::fs::canonicalize(&candidate).map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to resolve terminal working_dir `{raw_dir}`: {err}"
            ))
        })?;

        if !canonical.is_dir() {
            return Err(CoreError::ConfigError(format!(
                "terminal working_dir `{raw_dir}` is not a directory"
            )));
        }

        if !self
            .canonical_working_dirs
            .iter()
            .any(|allowed| canonical.starts_with(allowed))
        {
            return Err(CoreError::TaintBlocked(format!(
                "terminal working_dir `{raw_dir}` resolves outside allowed working directories"
            )));
        }

        Ok(canonical)
    }

    fn configure_scrubbed_env(
        &self,
        cmd: &mut Command,
        request: &TerminalCommandRequest,
    ) -> Result<(), CoreError> {
        // Always clear inherited environment first so BYOK API keys and ambient secrets are
        // never leaked to child processes.
        cmd.env_clear();

        // Fail closed if the request attempts to inject any non-allowlisted environment variable.
        for key in request.env.keys() {
            if !self.allowed_env_set.contains(key) {
                return Err(CoreError::TaintBlocked(format!(
                    "terminal environment variable `{key}` is not in allowed_env_keys"
                )));
            }
        }

        // Copy only explicitly allowlisted keys from the ambient host environment.
        for key in &self.config.allowed_env_keys {
            if let Some(value) = std::env::var_os(key) {
                cmd.env(key, value);
            }
        }

        // Apply allowlisted request-level overrides.
        for (key, value) in &request.env {
            cmd.env(key, value);
        }

        Ok(())
    }
}

impl TerminalBackend for DesktopOsTerminalRunner {
    fn execute_command(
        &self,
        tab_id: TabId,
        request: &TerminalCommandRequest,
        approval: TerminalApprovalToken,
    ) -> Result<TerminalCommandResult, CoreError> {
        // Fail closed: re-validate the request and verify the HITL approval token against the
        // caller-supplied tab_id.
        request.validate()?;
        approval.verify(tab_id, request)?;

        let program = request.program.trim();
        self.verify_program_allowed(program)?;
        let working_dir = self.resolve_and_verify_working_dir(request.working_dir.as_deref())?;

        // Direct argv execution: never invoke a shell interpreter.
        let mut cmd = Command::new(program);
        cmd.args(&request.args)
            .current_dir(&working_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        self.configure_scrubbed_env(&mut cmd, request)?;

        let mut child = cmd.spawn().map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to spawn desktop terminal command `{program}`: {err}"
            ))
        })?;

        let stdout_cap = self
            .config
            .max_stdout_bytes
            .min(request.max_output_bytes)
            .min(MAX_TERMINAL_OUTPUT_CAP_BYTES);
        let stderr_cap = self
            .config
            .max_stderr_bytes
            .min(request.max_output_bytes)
            .min(MAX_TERMINAL_OUTPUT_CAP_BYTES);

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        let stdout_handle =
            std::thread::spawn(move || read_bounded_stream(stdout_pipe, stdout_cap));
        let stderr_handle =
            std::thread::spawn(move || read_bounded_stream(stderr_pipe, stderr_cap));

        let effective_timeout_ms = request
            .timeout_ms
            .min(self.config.max_timeout_ms)
            .min(MAX_TERMINAL_TIMEOUT_MS);
        let deadline = Instant::now() + Duration::from_millis(effective_timeout_ms);

        let status = loop {
            match child.try_wait() {
                Ok(Some(exit_status)) => break exit_status,
                Ok(None) => {
                    let now = Instant::now();
                    if now >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = stdout_handle.join();
                        let _ = stderr_handle.join();
                        return Err(CoreError::TaintBlocked(format!(
                            "terminal command `{program}` exceeded timeout of {effective_timeout_ms}ms and was terminated"
                        )));
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    std::thread::sleep(remaining.min(TIMEOUT_POLL_INTERVAL));
                }
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(CoreError::ConfigError(format!(
                        "failed while waiting for terminal command `{program}`: {err}"
                    )));
                }
            }
        };

        let (stdout_bytes, stdout_truncated) = stdout_handle
            .join()
            .map_err(|_| CoreError::ConfigError("stdout reader thread panicked".to_owned()))?;
        let (stderr_bytes, stderr_truncated) = stderr_handle
            .join()
            .map_err(|_| CoreError::ConfigError("stderr reader thread panicked".to_owned()))?;

        let (stdout, stdout_decode_truncated) =
            decode_bounded_utf8(stdout_bytes, stdout_cap, stdout_truncated);
        let (stderr, stderr_decode_truncated) =
            decode_bounded_utf8(stderr_bytes, stderr_cap, stderr_truncated);
        let exit_code = status.code().unwrap_or(-1);

        let mut result = TerminalCommandResult::with_bounded_output(
            stdout,
            stderr,
            exit_code,
            request.max_output_bytes,
        );
        result.truncated = result.truncated || stdout_decode_truncated || stderr_decode_truncated;
        Ok(result)
    }
}

/// Drains `pipe` into a buffer capped at `max_bytes` while discarding any excess bytes in fixed
/// stack chunks so unbounded child output cannot cause OOM or pipe deadlocks.
fn read_bounded_stream<R: Read>(pipe: Option<R>, max_bytes: usize) -> (Vec<u8>, bool) {
    let Some(mut reader) = pipe else {
        return (Vec::new(), false);
    };

    let mut captured = Vec::with_capacity(max_bytes.min(STREAM_READ_CHUNK_BYTES));
    let mut chunk = [0u8; STREAM_READ_CHUNK_BYTES];
    let mut truncated = false;

    loop {
        match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let remaining = max_bytes.saturating_sub(captured.len());
                if remaining > 0 {
                    let to_copy = n.min(remaining);
                    captured.extend_from_slice(&chunk[..to_copy]);
                    if n > to_copy {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
        }
    }

    (captured, truncated)
}

/// Converts captured bytes to UTF-8 without exceeding `max_bytes`, trimming any incomplete
/// trailing multi-byte UTF-8 sequence caused by byte-level truncation.
fn decode_bounded_utf8(
    mut bytes: Vec<u8>,
    max_bytes: usize,
    was_truncated: bool,
) -> (String, bool) {
    if was_truncated
        && let Err(err) = std::str::from_utf8(&bytes)
        && err.error_len().is_none()
    {
        bytes.truncate(err.valid_up_to());
    }

    let mut text = String::from_utf8_lossy(&bytes).into_owned();
    let mut truncated = was_truncated;
    if text.len() > max_bytes {
        let mut end = max_bytes;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        truncated = true;
    }
    (text, truncated)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use browser_core::{HandoffResolution, TabId, TrustLevel, mint_terminal_approval_from_human};

    use super::*;

    static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let id = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path =
                std::env::temp_dir().join(format!("rust-browser-term-runner-{label}-{pid}-{id}"));
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn mint_approved(request: &TerminalCommandRequest) -> TerminalApprovalToken {
        mint_terminal_approval_from_human(&HandoffResolution::Approved, TabId(1), request)
            .expect("human approval should mint token")
    }

    #[test]
    fn config_validation_rejects_invalid_settings() {
        // Default config has empty allowed_working_dirs and fails closed.
        assert!(DesktopOsTerminalRunner::new(DesktopTerminalRunnerConfig::default()).is_err());

        let temp = TempDirGuard::new("validate");
        let missing = temp.path().join("does-not-exist");
        assert!(
            DesktopOsTerminalRunner::new(DesktopTerminalRunnerConfig::with_working_dir(&missing))
                .is_err()
        );

        let file_path = temp.path().join("not-a-dir.txt");
        std::fs::write(&file_path, b"hello").expect("write temp file");
        assert!(
            DesktopOsTerminalRunner::new(DesktopTerminalRunnerConfig::with_working_dir(&file_path))
                .is_err()
        );

        let mut bad_stdout = DesktopTerminalRunnerConfig::with_working_dir(temp.path());
        bad_stdout.max_stdout_bytes = 0;
        assert!(DesktopOsTerminalRunner::new(bad_stdout).is_err());

        let mut bad_stderr = DesktopTerminalRunnerConfig::with_working_dir(temp.path());
        bad_stderr.max_stderr_bytes = MAX_TERMINAL_OUTPUT_CAP_BYTES + 1;
        assert!(DesktopOsTerminalRunner::new(bad_stderr).is_err());

        let mut bad_timeout = DesktopTerminalRunnerConfig::with_working_dir(temp.path());
        bad_timeout.max_timeout_ms = MAX_TERMINAL_TIMEOUT_MS + 1;
        assert!(DesktopOsTerminalRunner::new(bad_timeout).is_err());

        let mut bad_env = DesktopTerminalRunnerConfig::with_working_dir(temp.path());
        bad_env.allowed_env_keys.push("BAD=KEY".to_owned());
        assert!(DesktopOsTerminalRunner::new(bad_env).is_err());

        let mut bad_prog = DesktopTerminalRunnerConfig::with_working_dir(temp.path());
        bad_prog.allowed_programs = Some(vec!["   ".to_owned()]);
        assert!(DesktopOsTerminalRunner::new(bad_prog).is_err());
    }

    #[test]
    fn hitl_token_mismatch_and_untrusted_requests_are_rejected() {
        let temp = TempDirGuard::new("hitl");
        let runner = DesktopOsTerminalRunner::new(DesktopTerminalRunnerConfig::with_working_dir(
            temp.path(),
        ))
        .expect("valid runner");

        let req_a =
            TerminalCommandRequest::new("echo", vec!["alpha".to_owned()], TrustLevel::UserDirect);
        let req_b =
            TerminalCommandRequest::new("echo", vec!["beta".to_owned()], TrustLevel::UserDirect);
        let token_for_a = mint_approved(&req_a);

        // Using token_for_a against req_b must fail closed before spawning any process.
        let err = runner
            .execute_command(TabId(1), &req_b, token_for_a)
            .expect_err("mismatched token must be rejected");
        assert!(matches!(err, CoreError::TaintBlocked(_)));

        // Cross-tab execution (token minted for TabId(1) invoked with TabId(2)) must fail closed.
        let cross_tab_token = mint_approved(&req_a);
        let err = runner
            .execute_command(TabId(2), &req_a, cross_tab_token)
            .expect_err("cross-tab token must be rejected");
        assert!(matches!(err, CoreError::TaintBlocked(_)));

        // UntrustedWebContent must never pass even if a caller passes an unrelated token.
        let untrusted = TerminalCommandRequest::new(
            "echo",
            vec!["alpha".to_owned()],
            TrustLevel::UntrustedWebContent,
        );
        let token_for_untrusted = mint_approved(&req_a);
        let err = runner
            .execute_command(TabId(1), &untrusted, token_for_untrusted)
            .expect_err("untrusted request must be rejected");
        assert!(matches!(err, CoreError::TaintBlocked(_)));
    }

    #[test]
    fn working_dir_traversal_and_outside_paths_are_rejected() {
        let outer = TempDirGuard::new("cwd-outer");
        let inner = outer.path().join("workspace");
        std::fs::create_dir_all(&inner).expect("create inner workspace");

        let runner =
            DesktopOsTerminalRunner::new(DesktopTerminalRunnerConfig::with_working_dir(&inner))
                .expect("valid runner");

        // `..` traversal is rejected.
        let mut traversal_req =
            TerminalCommandRequest::new("echo", vec!["hi".to_owned()], TrustLevel::UserDirect);
        traversal_req.working_dir = Some(format!("{}/..", inner.display()));
        assert!(traversal_req.validate().is_err());

        // Path outside allowed_working_dirs (parent directory) is rejected.
        let mut outside_req =
            TerminalCommandRequest::new("echo", vec!["hi".to_owned()], TrustLevel::UserDirect);
        outside_req.working_dir = Some(outer.path().display().to_string());
        let token = mint_approved(&outside_req);
        let err = runner
            .execute_command(TabId(1), &outside_req, token)
            .expect_err("working_dir outside allowlist must be rejected");
        assert!(matches!(err, CoreError::TaintBlocked(_)));

        // Symlink inside allowed_working_dirs pointing outside must also be rejected after
        // canonicalization.
        #[cfg(unix)]
        {
            let escape_link = inner.join("escape-link");
            std::os::unix::fs::symlink(outer.path(), &escape_link)
                .expect("create symlink for test");
            let mut symlink_req =
                TerminalCommandRequest::new("echo", vec!["hi".to_owned()], TrustLevel::UserDirect);
            symlink_req.working_dir = Some(escape_link.display().to_string());
            let symlink_token = mint_approved(&symlink_req);
            let err = runner
                .execute_command(TabId(1), &symlink_req, symlink_token)
                .expect_err("symlink escaping allowlist must be rejected");
            assert!(matches!(err, CoreError::TaintBlocked(_)));
        }
    }

    #[cfg(unix)]
    #[test]
    fn direct_argv_execution_does_not_interpolate_shell_metacharacters() {
        let temp = TempDirGuard::new("no-shell");
        let mut config = DesktopTerminalRunnerConfig::with_working_dir(temp.path());
        config.allowed_programs = Some(vec!["/bin/echo".to_owned()]);
        let runner = DesktopOsTerminalRunner::new(config).expect("valid runner");

        let payload = "; echo INJECTED && $(whoami) $HOME";
        let req = TerminalCommandRequest::new(
            "/bin/echo",
            vec![payload.to_owned()],
            TrustLevel::UserDirect,
        );
        let token = mint_approved(&req);
        let result = runner
            .execute_command(TabId(1), &req, token)
            .expect("direct argv echo should succeed");
        assert_eq!(result.exit_code, 0);
        assert_eq!(result.stdout.trim_end_matches('\n'), payload);
        assert!(!result.truncated);

        // Disallowed program must be rejected by allowed_programs.
        let disallowed = TerminalCommandRequest::new("/bin/pwd", vec![], TrustLevel::UserDirect);
        let disallowed_token = mint_approved(&disallowed);
        let err = runner
            .execute_command(TabId(1), &disallowed, disallowed_token)
            .expect_err("program outside allowlist must be rejected");
        assert!(matches!(err, CoreError::TaintBlocked(_)));
    }

    #[cfg(unix)]
    #[test]
    fn env_scrubbing_blocks_ambient_secrets_and_enforces_allowlist() {
        let temp = TempDirGuard::new("env-scrub");
        let env_bin = if Path::new("/usr/bin/env").exists() {
            "/usr/bin/env"
        } else {
            "env"
        };

        // Confirm the test process has ambient Cargo environment variables.
        assert!(
            std::env::var_os("CARGO_PKG_NAME").is_some(),
            "cargo test always provides CARGO_PKG_NAME in ambient env"
        );
        assert!(
            std::env::var_os("CARGO_MANIFEST_DIR").is_some(),
            "cargo test always provides CARGO_MANIFEST_DIR in ambient env"
        );

        // 1. Default allowed_env_keys is empty -> zero ambient variables inherited.
        let runner_clean = DesktopOsTerminalRunner::new(
            DesktopTerminalRunnerConfig::with_working_dir(temp.path()),
        )
        .expect("valid runner");
        let req = TerminalCommandRequest::new(env_bin, vec![], TrustLevel::UserDirect);
        let token = mint_approved(&req);
        let result = runner_clean
            .execute_command(TabId(1), &req, token)
            .expect("env command should succeed");
        assert_eq!(result.exit_code, 0);
        assert!(
            !result.stdout.contains("CARGO_PKG_NAME"),
            "ambient CARGO_PKG_NAME must be scrubbed, got: {:?}",
            result.stdout
        );
        assert!(
            !result.stdout.contains("CARGO_MANIFEST_DIR"),
            "ambient CARGO_MANIFEST_DIR must be scrubbed, got: {:?}",
            result.stdout
        );

        // 2. Non-allowlisted request.env key must be rejected fail-closed.
        let mut bad_env_req = TerminalCommandRequest::new(env_bin, vec![], TrustLevel::UserDirect);
        bad_env_req
            .env
            .insert("BYOK_SECRET_KEY".to_owned(), "sk-live-secret".to_owned());
        let bad_env_token = mint_approved(&bad_env_req);
        let err = runner_clean
            .execute_command(TabId(1), &bad_env_req, bad_env_token)
            .expect_err("non-allowlisted request.env key must be rejected");
        assert!(matches!(err, CoreError::TaintBlocked(_)));

        // 3. Explicitly allowlisted keys are forwarded while all others remain scrubbed.
        let mut allow_cfg = DesktopTerminalRunnerConfig::with_working_dir(temp.path());
        allow_cfg.allowed_env_keys = vec!["CARGO_PKG_NAME".to_owned(), "SAFE_FLAG".to_owned()];
        let runner_allow = DesktopOsTerminalRunner::new(allow_cfg).expect("valid runner");
        let mut allow_req = TerminalCommandRequest::new(env_bin, vec![], TrustLevel::UserDirect);
        allow_req
            .env
            .insert("SAFE_FLAG".to_owned(), "enabled".to_owned());
        let allow_token = mint_approved(&allow_req);
        let allow_result = runner_allow
            .execute_command(TabId(1), &allow_req, allow_token)
            .expect("allowlisted env should succeed");
        assert!(allow_result.stdout.contains("CARGO_PKG_NAME=browser-app"));
        assert!(allow_result.stdout.contains("SAFE_FLAG=enabled"));
        assert!(!allow_result.stdout.contains("CARGO_MANIFEST_DIR"));
    }

    #[cfg(unix)]
    #[test]
    fn bounded_output_truncates_stdout_and_stderr_without_oom() {
        let temp = TempDirGuard::new("truncate");
        let mut config = DesktopTerminalRunnerConfig::with_working_dir(temp.path());
        config.max_stdout_bytes = 16;
        config.max_stderr_bytes = 16;
        let runner = DesktopOsTerminalRunner::new(config).expect("valid runner");

        // Emit more than 16 bytes on stdout (including multi-byte UTF-8 characters).
        let big_arg = "🦀".repeat(32);
        let req = TerminalCommandRequest::new("/bin/echo", vec![big_arg], TrustLevel::UserDirect);
        let token = mint_approved(&req);
        let result = runner
            .execute_command(TabId(1), &req, token)
            .expect("bounded stdout echo should succeed");
        assert_eq!(result.exit_code, 0);
        assert!(result.truncated);
        assert!(result.stdout.len() <= 16);
        assert!(!result.stdout.is_empty());

        // Emit stderr via `ls` on a nonexistent path and verify stderr cap.
        let missing_path = temp
            .path()
            .join("definitely-missing-file-for-stderr-cap-test");
        let ls_bin = if Path::new("/bin/ls").exists() {
            "/bin/ls"
        } else {
            "/usr/bin/ls"
        };
        let stderr_req = TerminalCommandRequest::new(
            ls_bin,
            vec![missing_path.display().to_string()],
            TrustLevel::UserDirect,
        );
        let stderr_token = mint_approved(&stderr_req);
        let stderr_result = runner
            .execute_command(TabId(1), &stderr_req, stderr_token)
            .expect("bounded stderr command should complete");
        assert_ne!(stderr_result.exit_code, 0);
        assert!(stderr_result.truncated);
        assert!(stderr_result.stderr.len() <= 16);
        assert!(!stderr_result.stderr.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn timeout_kills_child_process_on_expiry() {
        let temp = TempDirGuard::new("timeout");
        let mut config = DesktopTerminalRunnerConfig::with_working_dir(temp.path());
        config.max_timeout_ms = 120;
        let runner = DesktopOsTerminalRunner::new(config).expect("valid runner");

        let sleep_bin = if Path::new("/bin/sleep").exists() {
            "/bin/sleep"
        } else {
            "/usr/bin/sleep"
        };
        let mut req =
            TerminalCommandRequest::new(sleep_bin, vec!["5".to_owned()], TrustLevel::UserDirect);
        req.timeout_ms = 5_000;
        let token = mint_approved(&req);

        let started = Instant::now();
        let err = runner
            .execute_command(TabId(1), &req, token)
            .expect_err("long-running sleep must time out");
        let elapsed = started.elapsed();

        assert!(
            matches!(err, CoreError::TaintBlocked(ref msg) if msg.contains("timeout")),
            "unexpected error: {err:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "timeout enforcement took too long: {elapsed:?}"
        );
    }
}
