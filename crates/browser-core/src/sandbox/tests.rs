use crate::device::DeviceFormFactor;
use crate::error::CoreError;
use crate::handoff::HandoffResolution;
use crate::tab::TabId;
use crate::taint::TrustLevel;

use super::*;

struct EchoTerminalBackend;

impl TerminalBackend for EchoTerminalBackend {
    fn execute_command(
        &self,
        tab_id: TabId,
        request: &TerminalCommandRequest,
        approval: TerminalApprovalToken,
    ) -> Result<TerminalCommandResult, CoreError> {
        approval.verify(tab_id, request)?;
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
            "/etc-custom".to_owned(),
            "data/tmp".to_owned(),
        ],
    )
    .expect("valid limits should pass");
    assert_eq!(valid.allowed_virtual_dirs.len(), 4);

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

    // Host escapes, traversal, NUL bytes, dot-segment aliases, and Windows/UNC paths must fail.
    let forbidden_dirs = [
        "",
        "   ",
        "/",
        "/.",
        "/./.",
        "/./etc",
        "/./proc",
        "/./root",
        "/./home",
        "/.//var",
        "/./etc/passwd",
        "/etc/.",
        "/./ETC",
        ".",
        "./",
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
        let sandbox =
            PolicyCheckingWasiSandbox::with_noop(form_factor, SandboxExecutionPolicy::default());
        let out = sandbox
            .execute_wasi(&req, &limits)
            .expect("WASI must be permitted on all form factors");
        assert_eq!(out.exit_code, 0);
    }

    // Untrusted web content requesting virtual directory mounts pauses for human approval.
    let untrusted_req =
        WasiExecutionRequest::new("untrusted-wasm", TrustLevel::UntrustedWebContent);
    let dir_limits = WasiResourceLimits::new(10_000, 1024 * 1024, 1_000, vec!["/workspace".into()])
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

    // Approved resolution mints a token bound to tab + normalized command digest.
    let token = mint_terminal_approval_from_human(&HandoffResolution::Approved, tab, &req)
        .expect("approved resolution should mint token");
    assert_eq!(token.tab_id(), tab);
    assert_eq!(token.command_digest(), req.normalized_command_digest());
    assert_eq!(token.command_digest_hex().len(), 64);
    assert!(
        token
            .command_digest_hex()
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    );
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

    // Length-prefixed SHA-256 digest prevents argument split collisions.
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
        split_a.normalized_command_digest(),
        split_b.normalized_command_digest()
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
    let other_tab = TabId(2);
    let req = TerminalCommandRequest::new(
        "git",
        vec!["status".to_owned()],
        TrustLevel::ExternalToolOutput,
    );

    let desktop_backend = PolicyCheckingTerminalBackend::new(
        DeviceFormFactor::Desktop,
        SandboxExecutionPolicy::default(),
        EchoTerminalBackend,
    );
    let token = SandboxExecutionPolicy::mint_terminal_approval_from_human(
        &HandoffResolution::Approved,
        tab,
        &req,
    )
    .expect("token minted");
    let output = desktop_backend
        .execute_for_tab(tab, &req, token)
        .expect("desktop terminal with valid token should succeed");
    assert_eq!(output.exit_code, 0);
    assert!(output.stdout.contains("ran git"));

    // Cross-tab execute_command call on PolicyCheckingTerminalBackend must be rejected.
    let cross_tab_token = SandboxExecutionPolicy::mint_terminal_approval_from_human(
        &HandoffResolution::Approved,
        tab,
        &req,
    )
    .expect("token minted");
    assert!(matches!(
        desktop_backend.execute_command(other_tab, &req, cross_tab_token),
        Err(CoreError::TaintBlocked(_))
    ));

    let phone_backend = PolicyCheckingTerminalBackend::new(
        DeviceFormFactor::Phone,
        SandboxExecutionPolicy::default(),
        EchoTerminalBackend,
    );
    let phone_token = SandboxExecutionPolicy::mint_terminal_approval_from_human(
        &HandoffResolution::Approved,
        tab,
        &req,
    )
    .expect("token minted");
    assert!(matches!(
        phone_backend.execute_for_tab(tab, &req, phone_token),
        Err(CoreError::TaintBlocked(_))
    ));

    let disabled = DisabledTerminalBackend;
    let disabled_token = SandboxExecutionPolicy::mint_terminal_approval_from_human(
        &HandoffResolution::Approved,
        tab,
        &req,
    )
    .expect("token minted");
    assert!(matches!(
        disabled.execute_command(tab, &req, disabled_token),
        Err(CoreError::TaintBlocked(_))
    ));
}

#[test]
fn sha256_matches_fips_180_4_test_vectors_and_distinguishes_command_fields() {
    use super::terminal::{Sha256, format_sha256_hex};

    // NIST FIPS 180-4 SHA-256 test vectors.
    assert_eq!(
        format_sha256_hex(&Sha256::digest(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        format_sha256_hex(&Sha256::digest(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        format_sha256_hex(&Sha256::digest(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        )),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );

    // Streaming updates across arbitrary chunk boundaries produce identical digests.
    let mut streaming = Sha256::new();
    streaming.update(b"abcdbcdecdefdefg");
    streaming.update(b"efghfghighijhijk");
    streaming.update(b"ijkljklmklmnlmnomnopnopq");
    assert_eq!(
        format_sha256_hex(&streaming.finalize()),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );

    // Distinct command fields produce distinct 256-bit digests.
    let base = TerminalCommandRequest::new("echo", vec!["hello".into()], TrustLevel::UserDirect);
    let diff_program =
        TerminalCommandRequest::new("printf", vec!["hello".into()], TrustLevel::UserDirect);
    let diff_args =
        TerminalCommandRequest::new("echo", vec!["world".into()], TrustLevel::UserDirect);
    let mut diff_cwd = base.clone();
    diff_cwd.working_dir = Some("/tmp".into());
    let mut diff_env = base.clone();
    diff_env.env.insert("FOO".into(), "BAR".into());

    let digests = [
        base.normalized_command_digest(),
        diff_program.normalized_command_digest(),
        diff_args.normalized_command_digest(),
        diff_cwd.normalized_command_digest(),
        diff_env.normalized_command_digest(),
    ];
    for i in 0..digests.len() {
        for j in (i + 1)..digests.len() {
            assert_ne!(digests[i], digests[j], "digests {i} and {j} must differ");
        }
    }

    // Trimming program whitespace normalizes consistently.
    let padded_program =
        TerminalCommandRequest::new("  echo  ", vec!["hello".into()], TrustLevel::UserDirect);
    assert_eq!(
        base.normalized_command_digest(),
        padded_program.normalized_command_digest()
    );
}
