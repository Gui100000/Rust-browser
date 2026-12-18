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
    let runner =
        DesktopOsTerminalRunner::new(DesktopTerminalRunnerConfig::with_working_dir(temp.path()))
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
        std::os::unix::fs::symlink(outer.path(), &escape_link).expect("create symlink for test");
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
    let runner_clean =
        DesktopOsTerminalRunner::new(DesktopTerminalRunnerConfig::with_working_dir(temp.path()))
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
