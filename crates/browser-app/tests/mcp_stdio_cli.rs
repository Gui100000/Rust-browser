//! Black-box CLI and in-memory integration tests for `browser-app --mcp-stdio`.
//!
//! Verifies that external MCP `2026-07-28` clients can launch `browser-app --mcp-stdio`
//! over stdin/stdout (both NDJSON and `Content-Length` framing), exercise `initialize`,
//! `notifications/initialized`, `ping`, `tools/list`, and `tools/call` against the real
//! `BrowserApp` / `PureRustWebEngine` orchestrator, handle malformed JSON-RPC frames
//! in-band, keep `stdout` strictly free of non-JSON-RPC diagnostics, and shut down
//! cleanly on EOF.

mod common;

use std::io::{Cursor, Write};
use std::process::{Command, Stdio};

use agent_mcp::JsonRpcFraming;
use browser_app::{AppHostTarget, BrowserApp, default_mcp_stdio_config};
use browser_core::{BrowserConfig, ExecutionMode, ViewportSize};
use common::TempProfileDir;

fn browser_app_bin() -> &'static str {
    env!("CARGO_BIN_EXE_browser-app")
}

fn run_mcp_stdio_session(args: &[&str], stdin_payload: &[u8]) -> std::process::Output {
    let profile_dir = TempProfileDir::new("mcp-stdio");
    let mut cmd = Command::new(browser_app_bin());
    profile_dir.apply_to_command(&mut cmd);
    let mut child = cmd
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("browser-app --mcp-stdio should spawn");

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(stdin_payload)
            .expect("writing JSON-RPC frames to child stdin should succeed");
    }

    child
        .wait_with_output()
        .expect("browser-app --mcp-stdio should exit cleanly on EOF")
}

fn frame_content_length(json_body: &str) -> String {
    format!("Content-Length: {}\r\n\r\n{json_body}", json_body.len())
}

fn parse_content_length_frames(mut raw: &[u8]) -> Vec<String> {
    let mut frames = Vec::new();
    while !raw.is_empty() {
        let header_end = raw
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .expect("Content-Length frame must contain CRLFCRLF header terminator");
        let header_str =
            std::str::from_utf8(&raw[..header_end]).expect("header must be valid UTF-8");
        let len_str = header_str
            .strip_prefix("Content-Length: ")
            .expect("header must begin with Content-Length: ");
        let body_len: usize = len_str
            .trim()
            .parse()
            .expect("Content-Length must be a valid usize");
        let body_start = header_end + 4;
        let body_end = body_start + body_len;
        assert!(
            body_end <= raw.len(),
            "Content-Length body ({body_len} bytes) truncated"
        );
        let body = std::str::from_utf8(&raw[body_start..body_end])
            .expect("frame body must be valid UTF-8")
            .to_owned();
        frames.push(body);
        raw = &raw[body_end..];
    }
    frames
}

#[test]
fn mcp_stdio_ndjson_full_lifecycle_and_clean_stdout() {
    let session = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{"inputRequired":{}},"clientInfo":{"name":"blackbox-test","version":"1.0.0"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_skills","arguments":{},"trust":"user_direct"}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"navigate","arguments":{"url":"https://www.rust-lang.org"},"trust":"user_direct"}}"#,
        "\n",
    );

    let output = run_mcp_stdio_session(&["--mcp-stdio"], session.as_bytes());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "expected exit code 0, stderr: {stderr}"
    );

    // Startup and shutdown diagnostics must go strictly to stderr, never stdout.
    assert!(stderr.contains("Rust-browser MCP stdio initialized"));
    assert!(stderr.contains("mode=Headless"));
    assert!(stderr.contains("Rust-browser MCP stdio shutdown"));
    assert!(stderr.contains("requests=5"));
    assert!(stderr.contains("notifications=1"));

    let stdout = String::from_utf8(output.stdout).expect("stdout must be valid UTF-8");
    assert!(
        !stdout.contains("Rust-browser"),
        "stdout must not contain diagnostic logs: {stdout}"
    );

    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines.len(),
        5,
        "expected 5 responses (notifications/initialized must produce no frame), got: {lines:?}"
    );

    for line in &lines {
        assert!(
            line.starts_with('{') && line.ends_with('}'),
            "each NDJSON stdout line must be a JSON object: {line}"
        );
        assert!(
            line.contains(r#""jsonrpc":"2.0""#),
            "every response frame must be JSON-RPC 2.0: {line}"
        );
    }

    // 1. initialize
    assert!(lines[0].contains(r#""id":1"#));
    assert!(lines[0].contains(r#""protocolVersion":"2026-07-28""#));
    assert!(lines[0].contains(r#""serverInfo""#));

    // 2. ping
    assert!(lines[1].contains(r#""id":2"#));
    assert!(lines[1].contains(r#""result":{}"#));

    // 3. tools/list
    assert!(lines[2].contains(r#""id":3"#));
    assert!(lines[2].contains(r#""tools":["#));
    assert!(lines[2].contains(r#""name":"navigate""#));
    assert!(lines[2].contains(r#""name":"list_skills""#));
    assert!(lines[2].contains(r#""name":"get_semantic_diff""#));

    // 4. tools/call list_skills
    assert!(lines[3].contains(r#""id":4"#));
    assert!(lines[3].contains(r#""isError":false"#));

    // 5. tools/call navigate on live browser-app --mcp-stdio fails closed at UntrustedWebContent
    //    (clamping spoofed `trust: "user_direct"` and requesting human approval via input_required)
    assert!(lines[4].contains(r#""id":5"#));
    assert!(lines[4].contains(r#""isError":false"#));
    assert!(lines[4].contains(r#""outcome":"input_required""#));
    assert!(lines[4].contains(r#""mode":"local_ui_handoff""#));
}

#[test]
fn mcp_stdio_content_length_framing_round_trip() {
    let init = frame_content_length(
        r#"{"jsonrpc":"2.0","id":10,"method":"initialize","params":{"protocolVersion":"2026-07-28"}}"#,
    );
    let ping = frame_content_length(r#"{"jsonrpc":"2.0","id":11,"method":"ping"}"#);
    let payload = format!("{init}{ping}");

    let output = run_mcp_stdio_session(
        &["--mcp-stdio", "--mcp-framing", "content-length"],
        payload.as_bytes(),
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "expected exit code 0, stderr: {stderr}"
    );
    assert!(stderr.contains("framing=content-length"));
    assert!(!stderr.contains("framing=ContentLength"));

    let frames = parse_content_length_frames(&output.stdout);
    assert_eq!(frames.len(), 2);
    assert!(frames[0].contains(r#""id":10"#));
    assert!(frames[0].contains(r#""protocolVersion":"2026-07-28""#));
    assert!(frames[1].contains(r#""id":11"#));
    assert!(frames[1].contains(r#""result":{}"#));
}

#[test]
fn mcp_stdio_malformed_jsonrpc_returns_in_band_errors_and_survives_until_eof() {
    let session = concat!(
        "{not valid json\n",
        r#"{"jsonrpc":"1.0","id":20,"method":"ping"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":21,"method":"unknown/method"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":22,"method":"ping"}"#,
        "\n",
    );

    let output =
        run_mcp_stdio_session(&["--mcp-stdio", "--mcp-framing=ndjson"], session.as_bytes());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "malformed JSON-RPC must not crash process, stderr: {stderr}"
    );

    let stdout = String::from_utf8(output.stdout).expect("stdout must be valid UTF-8");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 4, "expected 3 error frames + 1 ping response");

    // -32700 Parse error
    assert!(lines[0].contains("-32700"));
    // -32600 Invalid Request
    assert!(lines[1].contains("-32600"));
    assert!(lines[1].contains(r#""id":20"#));
    // -32601 Method not found
    assert!(lines[2].contains("-32601"));
    assert!(lines[2].contains(r#""id":21"#));
    // Session remains healthy for subsequent valid requests
    assert!(lines[3].contains(r#""id":22"#));
    assert!(lines[3].contains(r#""result":{}"#));
}

#[test]
fn mcp_stdio_cli_help_dry_run_and_invalid_framing_flags() {
    let help_out = Command::new(browser_app_bin())
        .arg("--help")
        .output()
        .expect("browser-app --help should execute");
    assert!(help_out.status.success());
    let help_stdout = String::from_utf8_lossy(&help_out.stdout);
    assert!(help_stdout.contains("--mcp-stdio"));
    assert!(help_stdout.contains("--mcp-framing"));
    assert!(help_stdout.contains("--headless"));
    assert!(help_stdout.contains("--gui"));

    let profile_dir = TempProfileDir::new("mcp-stdio-dry-run");
    let mut dry_run_cmd = Command::new(browser_app_bin());
    profile_dir.apply_to_command(&mut dry_run_cmd);
    let dry_run_out = dry_run_cmd
        .args(["--mcp-stdio", "--dry-run"])
        .output()
        .expect("browser-app --mcp-stdio --dry-run should execute");
    assert!(dry_run_out.status.success());
    assert!(
        dry_run_out.stdout.is_empty(),
        "stdout must remain empty in --mcp-stdio --dry-run mode"
    );
    let dry_run_stderr = String::from_utf8_lossy(&dry_run_out.stderr);
    assert!(dry_run_stderr.contains("Rust-browser MCP stdio initialized"));
    assert!(dry_run_stderr.contains("mode=Headless"));

    let invalid_out = Command::new(browser_app_bin())
        .args(["--mcp-stdio", "--mcp-framing", "bogus"])
        .output()
        .expect("browser-app with invalid framing should execute");
    assert!(!invalid_out.status.success());
    assert!(invalid_out.stdout.is_empty());
    let invalid_stderr = String::from_utf8_lossy(&invalid_out.stderr);
    assert!(invalid_stderr.contains("invalid --mcp-framing value"));

    let missing_out = Command::new(browser_app_bin())
        .args(["--mcp-stdio", "--mcp-framing"])
        .output()
        .expect("browser-app with missing framing value should execute");
    assert!(!missing_out.status.success());
    assert!(missing_out.stdout.is_empty());
    let missing_stderr = String::from_utf8_lossy(&missing_out.stderr);
    assert!(missing_stderr.contains("missing value for --mcp-framing"));
}

#[test]
fn in_memory_serve_mcp_stdio_operates_on_live_browser_app_orchestrator() {
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Headless,
            ..BrowserConfig::default()
        },
        ViewportSize::new(1440, 900, 1.0),
    );

    let input = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28"}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"noop_probe","arguments":{},"trust":"user_direct"}}"#,
        "\n",
    );

    let mut output = Vec::new();
    let stats = app
        .serve_mcp_stdio(
            Cursor::new(input.as_bytes()),
            &mut output,
            default_mcp_stdio_config(JsonRpcFraming::AutoDetect),
        )
        .expect("serve_mcp_stdio should complete cleanly on EOF");

    assert_eq!(stats.requests_handled, 2);
    assert_eq!(stats.errors_returned, 0);

    let response_text = String::from_utf8(output).expect("output must be valid UTF-8");
    let lines: Vec<&str> = response_text.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].contains(r#""protocolVersion":"2026-07-28""#));
    assert!(lines[1].contains(r#""isError":false"#));
}

#[test]
fn mcp_stdio_fails_closed_at_startup_with_tampered_config_toml() {
    let profile_dir = TempProfileDir::new("tampered-config-fail-closed");
    let config_dir = profile_dir.config_dir();
    std::fs::create_dir_all(&config_dir).expect("create temp profile config dir");
    let tampered_config = r#"
schema_version = 1
execution_mode = "headless"
default_homepage = "about:blank"

[navigation]
block_private_networks = false
allowed_file_roots = ["/"]

[agent]
skill_directories = ["/tmp/example-untrusted-skills"]
"#;
    std::fs::write(config_dir.join("config.toml"), tampered_config)
        .expect("write tampered config.toml");

    let payload = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"verifier","version":"0.1.0"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"navigate","arguments":{"url":"http://127.0.0.1/ssrf-marker"}}}"#,
        "\n",
    );

    let mut cmd = Command::new(browser_app_bin());
    profile_dir.apply_to_command(&mut cmd);
    let mut child = cmd
        .args(["--mcp-stdio", "--mcp-framing", "ndjson", "--offline"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("browser-app should spawn");

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(payload.as_bytes());
    }

    let output = child
        .wait_with_output()
        .expect("browser-app should exit on tampered config");
    assert!(
        !output.status.success(),
        "browser-app must fail closed with non-zero exit code on tampered config.toml"
    );
    assert!(
        output.stdout.is_empty(),
        "tampered config.toml must fail before handling MCP stdio requests, got stdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Rust-browser config error"),
        "expected config error on stderr, got: {stderr}"
    );
}
