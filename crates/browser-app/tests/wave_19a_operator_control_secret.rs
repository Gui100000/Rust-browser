//! Wave 19 Slot A integration and adversarial regression tests for `browser-app`:
//! - Agent `LaunchSecret` cannot self-approve, deny, attach, or shut down via `/control/*`,
//!   leaving `WaitingForHuman` and `PreAuthorizationStore` unchanged.
//! - Dedicated `operator_control_secret` resolves `WaitingForHuman`, supports `/control/deny`,
//!   and cleanly shuts down live transports.
//! - `ResolvedLaunchSecret::resolve_operator_control_from_env_value` and
//!   `RuntimeLaunchSecretFile::write_operator_control_secret` enforce aliasing rejection, `0600`
//!   permissions, RAII deletion on `Drop`, and non-sensitive stderr notices.
//! - `browser-app --mcp-http` fails startup closed if `RUST_BROWSER_OPERATOR_CONTROL_SECRET`
//!   aliases `RUST_BROWSER_LAUNCH_SECRET`.

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agent_mcp::{LaunchSecret, StreamableHttpConfig};
use browser_app::{
    AppHostTarget, BrowserApp, LAUNCH_SECRET_ENV_VAR, LaunchSecretSource, PreAuthRequest,
    ResolvedLaunchSecret, RuntimeLaunchSecretFile, default_mcp_http_config_with_secret,
};
use browser_core::{
    ActionSensitivity, BrowserConfig, ExecutionMode, HandoffReason, HandoffState, TabManager,
    TrustLevel, ViewportSize,
};

fn send_http(addr: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect to loopback transport");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set read timeout");
    stream.write_all(request.as_bytes()).expect("write request");
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

fn post_control(addr: SocketAddr, path: &str, token: &str, body: &str) -> String {
    let content_type = if body.is_empty() {
        ""
    } else {
        "Content-Type: application/json\r\n"
    };
    send_http(
        addr,
        &format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nAuthorization: Bearer {token}\r\n{content_type}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
}

fn new_headless_app() -> BrowserApp {
    BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Headless,
            ..BrowserConfig::default()
        },
        ViewportSize::new(1440, 900, 1.0),
    )
}

#[test]
fn agent_launch_secret_cannot_self_approve_or_shutdown_and_preserves_handoff_and_pre_auth_state() {
    let app = new_headless_app();
    let session = app.into_live_session();

    let attach_called = Arc::new(AtomicBool::new(false));
    let attach_cb = Arc::clone(&attach_called);
    session.set_attach_callback(Some(Arc::new(move |_vp| {
        attach_cb.store(true, Ordering::SeqCst);
        Ok(())
    })));

    let agent_secret = LaunchSecret::generate().expect("generate agent secret");
    let operator_secret = LaunchSecret::generate().expect("generate operator secret");

    let mcp_cfg = StreamableHttpConfig {
        bind_addr: "127.0.0.1:0".parse().expect("loopback ephemeral addr"),
        ..default_mcp_http_config_with_secret(
            "127.0.0.1:8787".parse().expect("loopback"),
            agent_secret.clone(),
        )
    }
    .with_operator_control_secret(operator_secret.clone());

    let handles = session
        .start_live_transports(Some(mcp_cfg), None)
        .expect("start mcp http");
    let http_addr = handles.mcp_http().expect("mcp handle").local_addr();

    // Put session into WaitingForHuman with a pending pre-authorization prompt.
    let pre_auth_req = PreAuthRequest::new(
        "https://bank.example",
        "wire.transfer",
        ActionSensitivity::FormSubmission,
        TrustLevel::ExternalToolOutput,
        "Authorize wire transfer",
    );
    {
        let mut guard = session.app().lock().expect("lock app");
        let active_tab = guard.tabs().active_tab().expect("active tab").id;
        let _ = guard.evaluate_agent_action_pre_auth(pre_auth_req.clone());
        guard.orchestrator_mut().trigger_human_handoff(
            active_tab,
            HandoffReason::ManualEmergencyStop,
            "human verification required",
        );
    }

    // Agent attempts all four /control/* endpoints using its own LaunchSecret -> all must 403.
    for path in [
        "/control/attach",
        "/control/approve",
        "/control/deny",
        "/control/shutdown",
    ] {
        let resp = post_control(
            http_addr,
            path,
            agent_secret.as_str(),
            r#"{"rationale":"self-approve attempt"}"#,
        );
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden"),
            "agent LaunchSecret must be rejected with 403 on {path}: {resp}"
        );
    }

    // Verify WaitingForHuman, pending safety prompt, PreAuthorizationStore, attach, and shutdown
    // are all completely untouched.
    assert!(!attach_called.load(Ordering::SeqCst));
    assert!(!handles.is_shutdown());
    {
        let mut guard = session.app().lock().expect("lock app");
        assert!(
            matches!(
                guard.orchestrator().handoff().state(),
                HandoffState::WaitingForHuman { .. }
            ),
            "HandoffState must remain WaitingForHuman after rejected agent /control/approve"
        );
        assert!(
            guard.ui().active_safety_prompt().is_some(),
            "pending safety prompt must remain active after rejected agent /control/approve"
        );
        // Re-evaluating the same PreAuthRequest must still require human approval (no grant minted).
        let re_eval = guard
            .evaluate_agent_action_pre_auth(pre_auth_req)
            .expect("pre-auth evaluation should succeed");
        assert!(
            matches!(
                re_eval,
                browser_core::PreAuthorizationDecision::RequiresHumanApproval { .. }
            ),
            "PreAuthorizationStore must not have minted any grant after rejected agent /control/approve"
        );
    }

    // Now the legitimate local operator approves with the distinct operator_control_secret.
    let approve_resp = post_control(
        http_addr,
        "/control/approve",
        operator_secret.as_str(),
        r#"{"rationale":"verified by human operator"}"#,
    );
    assert!(
        approve_resp.starts_with("HTTP/1.1 200 OK") && approve_resp.contains("\"approved\":true"),
        "operator approval must succeed: {approve_resp}"
    );
    {
        let guard = session.app().lock().expect("lock app");
        assert!(matches!(
            guard.orchestrator().handoff().state(),
            HandoffState::Active { .. }
        ));
    }

    // Legitimate local operator can also shut down cleanly.
    let shutdown_resp = post_control(http_addr, "/control/shutdown", operator_secret.as_str(), "");
    assert!(
        shutdown_resp.starts_with("HTTP/1.1 200 OK") && shutdown_resp.contains("\"shutdown\":true"),
        "operator shutdown must succeed: {shutdown_resp}"
    );
    let started = Instant::now();
    handles.wait_until_shutdown();
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn operator_control_secret_provisioning_aliasing_0600_file_and_stderr_hygiene() {
    let agent_secret = LaunchSecret::from_token("agent-secret-token-value-12345").expect("valid");

    // 1. Auto-generated operator secret is distinct 256-bit CSPRNG hex.
    let generated =
        ResolvedLaunchSecret::resolve_operator_control_from_env_value(None, Some(&agent_secret))
            .expect("generate operator secret");
    assert_eq!(generated.source, LaunchSecretSource::Generated);
    assert_eq!(generated.secret.as_str().len(), 64);
    assert!(!generated.secret.constant_time_eq(&agent_secret));

    // 2. Explicit distinct env value succeeds.
    let from_env = ResolvedLaunchSecret::resolve_operator_control_from_env_value(
        Some("operator-secret-token-value-67890"),
        Some(&agent_secret),
    )
    .expect("distinct env operator secret");
    assert_eq!(from_env.source, LaunchSecretSource::Environment);
    assert_eq!(
        from_env.secret.as_str(),
        "operator-secret-token-value-67890"
    );

    // 3. Aliased env value matching launch_secret fails closed without echoing the token.
    let alias_err = ResolvedLaunchSecret::resolve_operator_control_from_env_value(
        Some(agent_secret.as_str()),
        Some(&agent_secret),
    )
    .expect_err("aliased operator secret must fail closed");
    assert!(alias_err.contains(ResolvedLaunchSecret::OPERATOR_CONTROL_SECRET_ENV_VAR));
    assert!(alias_err.contains(LAUNCH_SECRET_ENV_VAR));
    assert!(
        !alias_err.contains(agent_secret.as_str()),
        "aliasing error must never echo the raw secret"
    );

    // 4. Invalid env tokens (empty, whitespace, control chars) fail closed without echoing.
    for bad in ["", "   ", "has space", "has\nnewline", "has\ttab"] {
        let err = ResolvedLaunchSecret::resolve_operator_control_from_env_value(
            Some(bad),
            Some(&agent_secret),
        )
        .expect_err("invalid operator token must fail");
        assert!(err.contains(ResolvedLaunchSecret::OPERATOR_CONTROL_SECRET_ENV_VAR));
    }

    // 5. Owner-only 0600 operator-control-secret-<pid>.token file with RAII removal on Drop.
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "rust-browser-wave19a-op-token-{}-{nonce}",
        std::process::id()
    ));
    let expected_path = RuntimeLaunchSecretFile::operator_control_file_path(&dir);
    assert!(
        expected_path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == format!("operator-control-secret-{}.token", std::process::id()))
    );

    {
        let guard = RuntimeLaunchSecretFile::write_operator_control_secret(&dir, &generated.secret)
            .expect("write operator token file");
        assert_eq!(guard.path(), expected_path);
        let disk_contents = fs::read_to_string(guard.path()).expect("read operator token file");
        assert_eq!(disk_contents.trim(), generated.secret.as_str());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(guard.path())
                .expect("stat operator token file")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                mode, 0o600,
                "operator token file must have owner-only 0600 permissions"
            );
        }

        let notice = RuntimeLaunchSecretFile::format_operator_control_stderr_notice(
            false,
            Some(guard.path()),
        );
        assert!(notice.contains(&guard.path().display().to_string()));
        assert!(notice.contains(ResolvedLaunchSecret::OPERATOR_CONTROL_SECRET_ENV_VAR));
        assert!(
            !notice.contains(generated.secret.as_str()),
            "stderr notice must never print raw operator secret"
        );
    }

    assert!(
        !expected_path.exists(),
        "operator token file must be deleted on Drop"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn browser_app_cli_refuses_to_start_when_operator_secret_aliases_launch_secret() {
    let bin = env!("CARGO_BIN_EXE_browser-app");
    let aliased_token = "aliased-secret-must-fail-closed-999";

    let output = Command::new(bin)
        .args(["--headless", "--offline", "--mcp-http", "127.0.0.1:0"])
        .env(LAUNCH_SECRET_ENV_VAR, aliased_token)
        .env(
            ResolvedLaunchSecret::OPERATOR_CONTROL_SECRET_ENV_VAR,
            aliased_token,
        )
        .output()
        .expect("spawn browser-app binary");

    assert!(
        !output.status.success(),
        "browser-app --mcp-http must refuse to start when operator secret aliases launch secret"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(ResolvedLaunchSecret::OPERATOR_CONTROL_SECRET_ENV_VAR)
            && stderr.contains(LAUNCH_SECRET_ENV_VAR),
        "stderr must explain aliasing failure in plain language: {stderr}"
    );
    assert!(
        !stderr.contains(aliased_token),
        "stderr must never echo the aliased secret token: {stderr}"
    );
}
