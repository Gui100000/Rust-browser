//! Thin desktop CLI entrypoint for `Gui100000/Rust-browser`.
//!
//! Initializes [`browser_app::BrowserApp`] in [`browser_core::ExecutionMode::Gui`] by default,
//! or in [`browser_core::ExecutionMode::Headless`] when `--headless` is passed, and prints a
//! structured initialization summary.
//!
//! When `--mcp-stdio` is passed, initializes [`browser_app::BrowserApp`] in
//! [`browser_core::ExecutionMode::Headless`] and serves JSON-RPC 2.0 / MCP `2026-07-28`
//! requests over `stdin`/`stdout` backed by the live orchestrator while routing all startup
//! and diagnostic messages strictly to `stderr`.
//!
//! When compiled with `--features gui-wgpu` on desktop platforms and launched in
//! [`browser_core::ExecutionMode::Gui`], constructs a persistent main-thread
//! [`browser_ui::WgpuEguiUiHost`], drains initial [`browser_ui::HostBridgeState`] commands,
//! and runs the single-use `winit` desktop event loop (unless `--dry-run` is passed).

#![cfg_attr(
    all(target_os = "windows", not(debug_assertions)),
    windows_subsystem = "windows"
)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::env;
use std::io;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use agent_mcp::JsonRpcFraming;
#[cfg(feature = "desktop-profiles")]
use browser_app::DesktopTerminalRunnerConfig;
use browser_app::{
    AppHostTarget, BrowserApp, default_cdp_server_config, default_mcp_http_config,
    default_mcp_stdio_config, parse_loopback_socket_addr, parse_mcp_framing,
    parse_remote_debugging_port,
};
use browser_core::{BrowserConfig, ExecutionMode, ViewportSize};
use browser_ui::LayoutMode;

const CLI_USAGE: &str = "\
Usage: browser-app [OPTIONS]

Options:
  --gui                              Launch in desktop GUI mode (default; requires --features gui-wgpu)
  --headless                         Launch in Headless Grounding mode
  --offline                          Disable live HTTP/HTTPS fetching and use offline fallback pages
  --dry-run                          Initialize BrowserApp without entering GUI or transport server loops
  --mcp-stdio                        Serve MCP 2026-07-28 JSON-RPC 2.0 over stdin/stdout (Headless)
  --mcp-framing <MODE>               Wire framing for --mcp-stdio: auto (default), ndjson, content-length
  --mcp-http <ADDR>                  Serve loopback Streamable-HTTP MCP 2026-07-28 on <ADDR> (e.g. 127.0.0.1:8787)
  --remote-debugging-port <PORT>     Serve loopback CDP discovery & WebSocket on 127.0.0.1:<PORT> (1..=65535)
  --terminal-workdir <PATH>          Opt-in desktop HITL terminal allowlisted working directory (requires desktop-profiles)
  -h, --help                         Print this help message and exit";

const fn format_host_target(target: AppHostTarget) -> &'static str {
    match target {
        AppHostTarget::Desktop => "Desktop",
        AppHostTarget::Android => "Android",
        AppHostTarget::Ios => "iOS",
    }
}

const fn format_execution_mode(mode: ExecutionMode) -> &'static str {
    match mode {
        ExecutionMode::Gui => "GUI",
        ExecutionMode::Headless => "Headless",
    }
}

const fn format_layout_mode(mode: LayoutMode) -> &'static str {
    match mode {
        LayoutMode::DesktopMultiPane => "Desktop Multi-Pane",
        LayoutMode::TabletSplitView => "Tablet Split-View",
        LayoutMode::PhoneCompactSinglePane => "Phone Compact Single-Pane",
    }
}

const fn is_bidi_or_control_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

fn sanitize_cli_diagnostic_token(raw: &str) -> String {
    raw.chars()
        .filter(|&ch| !is_bidi_or_control_char(ch))
        .take(128)
        .collect()
}

fn validate_terminal_workdir_arg(raw: &str) -> Result<PathBuf, String> {
    if raw.trim().is_empty() {
        return Err(
            "missing value for --terminal-workdir; expected an existing directory path".to_owned(),
        );
    }
    if raw.chars().any(is_bidi_or_control_char) {
        return Err(
            "invalid --terminal-workdir; control and bidirectional override characters are not permitted"
                .to_owned(),
        );
    }
    let path = PathBuf::from(raw);
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(
            "invalid --terminal-workdir; parent directory traversal ('..') is not permitted"
                .to_owned(),
        );
    }
    Ok(path)
}

/// Parsed CLI options for the desktop `browser-app` binary.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CliOptions {
    mode: ExecutionMode,
    offline: bool,
    dry_run: bool,
    show_help: bool,
    mcp_stdio: bool,
    mcp_framing: JsonRpcFraming,
    mcp_http: Option<SocketAddr>,
    remote_debugging_port: Option<u16>,
    terminal_workdir: Option<PathBuf>,
}

impl CliOptions {
    fn from_args<I, S>(args: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut mode = ExecutionMode::Gui;
        let mut offline = false;
        let mut dry_run = false;
        let mut show_help = false;
        let mut mcp_stdio = false;
        let mut mcp_framing = JsonRpcFraming::AutoDetect;
        let mut mcp_http: Option<SocketAddr> = None;
        let mut remote_debugging_port: Option<u16> = None;
        let mut terminal_workdir: Option<PathBuf> = None;

        let mut iter = args.into_iter();
        while let Some(arg) = iter.next() {
            let text = arg.as_ref();
            if let Some(value) = text.strip_prefix("--mcp-framing=") {
                mcp_framing = parse_mcp_framing(value)?;
                continue;
            }
            if let Some(value) = text.strip_prefix("--mcp-http=") {
                mcp_http = Some(parse_loopback_socket_addr(value)?);
                continue;
            }
            if let Some(value) = text.strip_prefix("--remote-debugging-port=") {
                remote_debugging_port = Some(parse_remote_debugging_port(value)?);
                continue;
            }
            if let Some(value) = text.strip_prefix("--terminal-workdir=") {
                terminal_workdir = Some(validate_terminal_workdir_arg(value)?);
                continue;
            }
            match text {
                "--gui" => mode = ExecutionMode::Gui,
                "--headless" => mode = ExecutionMode::Headless,
                "--offline" => offline = true,
                "--dry-run" => dry_run = true,
                "--help" | "-h" => show_help = true,
                "--mcp-stdio" => mcp_stdio = true,
                "--mcp-framing" => {
                    let Some(next) = iter.next() else {
                        return Err(
                            "missing value for --mcp-framing; expected one of: auto, ndjson, content-length"
                                .to_owned(),
                        );
                    };
                    mcp_framing = parse_mcp_framing(next.as_ref())?;
                }
                "--mcp-http" => {
                    let Some(next) = iter.next() else {
                        return Err(
                            "missing value for --mcp-http; expected a loopback address such as 127.0.0.1:8787"
                                .to_owned(),
                        );
                    };
                    mcp_http = Some(parse_loopback_socket_addr(next.as_ref())?);
                }
                "--remote-debugging-port" => {
                    let Some(next) = iter.next() else {
                        return Err(
                            "missing value for --remote-debugging-port; expected a TCP port in 1..=65535"
                                .to_owned(),
                        );
                    };
                    remote_debugging_port = Some(parse_remote_debugging_port(next.as_ref())?);
                }
                "--terminal-workdir" => {
                    let Some(next) = iter.next() else {
                        return Err(
                            "missing value for --terminal-workdir; expected an existing directory path"
                                .to_owned(),
                        );
                    };
                    terminal_workdir = Some(validate_terminal_workdir_arg(next.as_ref())?);
                }
                unexpected => {
                    let safe_arg = sanitize_cli_diagnostic_token(unexpected);
                    return Err(format!(
                        "unexpected argument '{safe_arg}'; run with --help to see supported options"
                    ));
                }
            }
        }

        if mcp_stdio && (mcp_http.is_some() || remote_debugging_port.is_some()) {
            return Err(
                "--mcp-stdio cannot be combined with --mcp-http or --remote-debugging-port"
                    .to_owned(),
            );
        }

        if mcp_stdio || mcp_http.is_some() || remote_debugging_port.is_some() {
            mode = ExecutionMode::Headless;
        }

        Ok(Self {
            mode,
            offline,
            dry_run,
            show_help,
            mcp_stdio,
            mcp_framing,
            mcp_http,
            remote_debugging_port,
            terminal_workdir,
        })
    }
}

fn apply_cli_terminal_workdir(
    app: BrowserApp,
    terminal_workdir: Option<&Path>,
) -> Result<BrowserApp, String> {
    let Some(workdir) = terminal_workdir else {
        return Ok(app);
    };

    #[cfg(feature = "desktop-profiles")]
    {
        app.with_desktop_os_terminal_runner(DesktopTerminalRunnerConfig::with_working_dir(workdir))
            .map_err(|err| {
                format!(
                    "failed to configure --terminal-workdir `{}`: {err}",
                    workdir.display()
                )
            })
    }

    #[cfg(not(feature = "desktop-profiles"))]
    {
        let _ = (app, workdir);
        Err(
            "--terminal-workdir requires the `desktop-profiles` Cargo feature; desktop OS terminal execution is disabled in this build"
                .to_owned(),
        )
    }
}

fn configure_http_fetcher(app: BrowserApp, offline: bool) -> BrowserApp {
    if offline {
        return app;
    }

    #[cfg(feature = "net")]
    {
        app.with_live_http_fetcher()
    }

    #[cfg(not(feature = "net"))]
    {
        app
    }
}

fn main() -> ExitCode {
    let options = match CliOptions::from_args(env::args().skip(1)) {
        Ok(opts) => opts,
        Err(err) => {
            eprintln!("Rust-browser CLI error: {err}");
            return ExitCode::FAILURE;
        }
    };

    if options.show_help {
        println!("{CLI_USAGE}");
        return ExitCode::SUCCESS;
    }

    let initial_viewport = ViewportSize::new(1440, 900, 1.0);

    let config = BrowserConfig {
        execution_mode: options.mode,
        ..BrowserConfig::default()
    };

    let app = BrowserApp::new(AppHostTarget::Desktop, config, initial_viewport);
    let app = configure_http_fetcher(app, options.offline);
    let mut app = match apply_cli_terminal_workdir(app, options.terminal_workdir.as_deref()) {
        Ok(configured) => configured,
        Err(err) => {
            eprintln!("Rust-browser CLI error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let summary = app.status_summary();

    if options.mcp_stdio {
        eprintln!(
            "Rust-browser MCP stdio initialized | host={} mode={} framing={:?} tabs={} desktop_profiles={} handoff=\"{}\"",
            format_host_target(summary.host_target),
            format_execution_mode(summary.execution_mode),
            options.mcp_framing,
            summary.active_tab_count,
            summary.desktop_profiles_enabled,
            summary.handoff_badge,
        );

        if options.dry_run {
            return ExitCode::SUCCESS;
        }

        let stdin = io::stdin();
        let stdout = io::stdout();
        let transport_config = default_mcp_stdio_config(options.mcp_framing);
        return match app.serve_mcp_stdio(stdin.lock(), stdout.lock(), transport_config) {
            Ok(stats) => {
                eprintln!(
                    "Rust-browser MCP stdio shutdown | requests={} notifications={} errors={} oversized_rejected={}",
                    stats.requests_handled,
                    stats.notifications_handled,
                    stats.errors_returned,
                    stats.oversized_frames_rejected,
                );
                ExitCode::SUCCESS
            }
            Err(err) if err.kind() == io::ErrorKind::BrokenPipe => {
                eprintln!("Rust-browser MCP stdio client disconnected (broken pipe)");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("Rust-browser MCP stdio transport error: {err}");
                ExitCode::FAILURE
            }
        };
    }

    if options.mcp_http.is_some() || options.remote_debugging_port.is_some() {
        let mcp_http_label = options.mcp_http.map_or_else(
            || "disabled".to_owned(),
            |addr| format!("http://{addr}/mcp"),
        );
        let cdp_label = options.remote_debugging_port.map_or_else(
            || "disabled".to_owned(),
            |port| format!("http://127.0.0.1:{port}/json/version"),
        );

        println!(
            "Rust-browser live loopback transports initialized | host={} mode={} mcp_http=\"{}\" cdp=\"{}\" tabs={} handoff=\"{}\"",
            format_host_target(summary.host_target),
            format_execution_mode(summary.execution_mode),
            mcp_http_label,
            cdp_label,
            summary.active_tab_count,
            summary.handoff_badge,
        );

        if options.dry_run {
            return ExitCode::SUCCESS;
        }

        let mcp_cfg = options.mcp_http.map(default_mcp_http_config);
        let cdp_cfg = match options.remote_debugging_port {
            Some(port) => match default_cdp_server_config(port) {
                Ok(cfg) => Some(cfg),
                Err(err) => {
                    eprintln!("Rust-browser CLI error: {err}");
                    return ExitCode::FAILURE;
                }
            },
            None => None,
        };

        let _handles = match app.start_live_transports(mcp_cfg, cdp_cfg) {
            Ok(handles) => {
                if let Some(mcp_handle) = handles.mcp_http() {
                    println!(
                        "Rust-browser Streamable-HTTP MCP listening on {}",
                        mcp_handle.endpoint_url()
                    );
                }
                if let Some(cdp_handle) = handles.cdp() {
                    println!(
                        "Rust-browser CDP discovery listening on {}",
                        cdp_handle.version_url()
                    );
                }
                handles
            }
            Err(err) => {
                eprintln!("Rust-browser live transport startup error: {err}");
                return ExitCode::FAILURE;
            }
        };

        loop {
            thread::sleep(Duration::from_secs(60));
        }
    }

    println!(
        "Rust-browser initialized | host={} mode={} layout=\"{}\" tabs={} desktop_profiles={} handoff=\"{}\"",
        format_host_target(summary.host_target),
        format_execution_mode(summary.execution_mode),
        format_layout_mode(summary.layout_mode),
        summary.active_tab_count,
        summary.desktop_profiles_enabled,
        summary.handoff_badge,
    );

    #[cfg(not(all(
        feature = "gui-wgpu",
        not(any(target_os = "android", target_os = "ios"))
    )))]
    if options.mode == ExecutionMode::Gui && !options.dry_run {
        eprintln!(
            "Rust-browser desktop GUI mode is unavailable because `gui-wgpu` is not enabled in this build.\n\
             Rebuild with GUI support: cargo run -p browser-app --features gui-wgpu -- --gui\n\
             Or run in headless mode:  cargo run -p browser-app -- --headless"
        );
        return ExitCode::FAILURE;
    }

    #[cfg(all(
        feature = "gui-wgpu",
        not(any(target_os = "android", target_os = "ios"))
    ))]
    if options.mode == ExecutionMode::Gui {
        return browser_app::desktop_host::run_desktop_gui(
            &mut app,
            initial_viewport,
            options.dry_run,
        );
    }

    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_options_default_to_gui_without_dry_run() {
        let opts = CliOptions::from_args(Vec::<&str>::new());
        assert_eq!(
            opts,
            Ok(CliOptions {
                mode: ExecutionMode::Gui,
                offline: false,
                dry_run: false,
                show_help: false,
                mcp_stdio: false,
                mcp_framing: JsonRpcFraming::AutoDetect,
                mcp_http: None,
                remote_debugging_port: None,
                terminal_workdir: None,
            })
        );
    }

    #[test]
    fn cli_options_parse_headless_gui_help_and_dry_run_flags() {
        let headless = CliOptions::from_args(["--headless"]);
        assert!(headless.is_ok());
        if let Ok(opts) = headless {
            assert_eq!(opts.mode, ExecutionMode::Headless);
            assert!(!opts.dry_run);
            assert!(!opts.mcp_stdio);
        }

        let back_to_gui = CliOptions::from_args(["--headless", "--gui"]);
        assert!(back_to_gui.is_ok());
        if let Ok(opts) = back_to_gui {
            assert_eq!(opts.mode, ExecutionMode::Gui);
        }

        let dry_run = CliOptions::from_args(["--dry-run"]);
        assert!(dry_run.is_ok());
        if let Ok(opts) = dry_run {
            assert_eq!(opts.mode, ExecutionMode::Gui);
            assert!(opts.dry_run);
        }

        let help = CliOptions::from_args(["--help"]);
        assert!(help.is_ok());
        if let Ok(opts) = help {
            assert!(opts.show_help);
        }

        let short_help = CliOptions::from_args(["-h"]);
        assert!(short_help.is_ok());
        if let Ok(opts) = short_help {
            assert!(opts.show_help);
        }
    }

    #[test]
    fn cli_options_reject_unknown_arguments_with_help_hint() {
        let err = CliOptions::from_args(["--unknown", "--headless", "--dry-run"])
            .expect_err("unknown flags must return Err");
        assert!(err.contains("--unknown"));
        assert!(err.contains("--help"));

        let positional_err =
            CliOptions::from_args(["unexpected-arg"]).expect_err("positional args must return Err");
        assert!(positional_err.contains("unexpected-arg"));
        assert!(positional_err.contains("--help"));
    }

    #[test]
    fn status_formatters_emit_clean_human_readable_labels() {
        assert_eq!(format_host_target(AppHostTarget::Desktop), "Desktop");
        assert_eq!(format_host_target(AppHostTarget::Android), "Android");
        assert_eq!(format_host_target(AppHostTarget::Ios), "iOS");
        assert_eq!(format_execution_mode(ExecutionMode::Gui), "GUI");
        assert_eq!(format_execution_mode(ExecutionMode::Headless), "Headless");
        assert_eq!(
            format_layout_mode(LayoutMode::DesktopMultiPane),
            "Desktop Multi-Pane"
        );
        assert_eq!(
            format_layout_mode(LayoutMode::TabletSplitView),
            "Tablet Split-View"
        );
        assert_eq!(
            format_layout_mode(LayoutMode::PhoneCompactSinglePane),
            "Phone Compact Single-Pane"
        );
        assert!(CLI_USAGE.contains("--features gui-wgpu"));
    }

    #[test]
    fn cli_options_parse_mcp_stdio_and_framing_variants() {
        let stdio_default = CliOptions::from_args(["--mcp-stdio"]);
        assert_eq!(
            stdio_default,
            Ok(CliOptions {
                mode: ExecutionMode::Headless,
                offline: false,
                dry_run: false,
                show_help: false,
                mcp_stdio: true,
                mcp_framing: JsonRpcFraming::AutoDetect,
                mcp_http: None,
                remote_debugging_port: None,
                terminal_workdir: None,
            })
        );

        let stdio_overrides_gui =
            CliOptions::from_args(["--gui", "--mcp-stdio", "--mcp-framing", "ndjson"]);
        assert_eq!(
            stdio_overrides_gui,
            Ok(CliOptions {
                mode: ExecutionMode::Headless,
                offline: false,
                dry_run: false,
                show_help: false,
                mcp_stdio: true,
                mcp_framing: JsonRpcFraming::NewlineDelimited,
                mcp_http: None,
                remote_debugging_port: None,
                terminal_workdir: None,
            })
        );

        let equals_syntax =
            CliOptions::from_args(["--mcp-stdio", "--mcp-framing=content-length", "--dry-run"]);
        assert_eq!(
            equals_syntax,
            Ok(CliOptions {
                mode: ExecutionMode::Headless,
                offline: false,
                dry_run: true,
                show_help: false,
                mcp_stdio: true,
                mcp_framing: JsonRpcFraming::ContentLength,
                mcp_http: None,
                remote_debugging_port: None,
                terminal_workdir: None,
            })
        );

        let auto_syntax = CliOptions::from_args(["--mcp-stdio", "--mcp-framing", "auto"]);
        assert!(auto_syntax.is_ok());
        if let Ok(opts) = auto_syntax {
            assert_eq!(opts.mcp_framing, JsonRpcFraming::AutoDetect);
        }
    }

    #[test]
    fn cli_options_reject_invalid_or_missing_mcp_framing() {
        let missing = CliOptions::from_args(["--mcp-stdio", "--mcp-framing"]);
        assert!(missing.is_err());

        let invalid = CliOptions::from_args(["--mcp-stdio", "--mcp-framing", "xml"]);
        assert!(invalid.is_err());

        let invalid_eq = CliOptions::from_args(["--mcp-stdio", "--mcp-framing=msgpack"]);
        assert!(invalid_eq.is_err());
    }

    #[test]
    fn cli_options_parse_and_validate_terminal_workdir() {
        let parsed = CliOptions::from_args(["--headless", "--terminal-workdir", "/tmp"]);
        assert_eq!(
            parsed
                .as_ref()
                .ok()
                .and_then(|o| o.terminal_workdir.as_deref()),
            Some(Path::new("/tmp"))
        );

        let parsed_eq = CliOptions::from_args(["--headless", "--terminal-workdir=/tmp"]);
        assert_eq!(
            parsed_eq
                .as_ref()
                .ok()
                .and_then(|o| o.terminal_workdir.as_deref()),
            Some(Path::new("/tmp"))
        );

        assert!(CliOptions::from_args(["--terminal-workdir"]).is_err());
        assert!(CliOptions::from_args(["--terminal-workdir="]).is_err());
        assert!(CliOptions::from_args(["--terminal-workdir", "   "]).is_err());
        assert!(CLI_USAGE.contains("--terminal-workdir"));
    }

    #[test]
    fn cli_options_parse_and_fail_closed_for_mcp_http_and_remote_debugging_port() {
        let parsed = CliOptions::from_args([
            "--mcp-http",
            "127.0.0.1:8787",
            "--remote-debugging-port",
            "9222",
            "--dry-run",
        ]);
        assert_eq!(
            parsed,
            Ok(CliOptions {
                mode: ExecutionMode::Headless,
                offline: false,
                dry_run: true,
                show_help: false,
                mcp_stdio: false,
                mcp_framing: JsonRpcFraming::AutoDetect,
                mcp_http: Some("127.0.0.1:8787".parse().expect("valid loopback addr")),
                remote_debugging_port: Some(9222),
                terminal_workdir: None,
            })
        );

        let parsed_eq =
            CliOptions::from_args(["--mcp-http=[::1]:8788", "--remote-debugging-port=9333"]);
        assert!(parsed_eq.is_ok());
        if let Ok(opts) = parsed_eq {
            assert_eq!(opts.mode, ExecutionMode::Headless);
            assert_eq!(
                opts.mcp_http,
                Some("[::1]:8788".parse().expect("valid ipv6 loopback"))
            );
            assert_eq!(opts.remote_debugging_port, Some(9333));
        }

        // Fail-closed: non-loopback addresses must be rejected.
        for bad_addr in [
            "0.0.0.0:8787",
            "192.168.1.10:8787",
            "[::]:8787",
            "example.com:8787",
            "not-an-addr",
            "",
        ] {
            assert!(
                CliOptions::from_args(["--mcp-http", bad_addr]).is_err(),
                "must reject --mcp-http {bad_addr}"
            );
            assert!(
                CliOptions::from_args([&format!("--mcp-http={bad_addr}")]).is_err(),
                "must reject --mcp-http={bad_addr}"
            );
        }
        assert!(CliOptions::from_args(["--mcp-http"]).is_err());

        // Fail-closed: port 0 and invalid ports must be rejected.
        for bad_port in ["0", "65536", "-1", "abc", ""] {
            assert!(
                CliOptions::from_args(["--remote-debugging-port", bad_port]).is_err(),
                "must reject --remote-debugging-port {bad_port}"
            );
            assert!(
                CliOptions::from_args([&format!("--remote-debugging-port={bad_port}")]).is_err(),
                "must reject --remote-debugging-port={bad_port}"
            );
        }
        assert!(CliOptions::from_args(["--remote-debugging-port"]).is_err());

        // Combining --mcp-stdio with network transports must fail closed.
        assert!(CliOptions::from_args(["--mcp-stdio", "--mcp-http", "127.0.0.1:8787"]).is_err());
        assert!(CliOptions::from_args(["--mcp-stdio", "--remote-debugging-port", "9222"]).is_err());

        assert!(CLI_USAGE.contains("--mcp-http"));
        assert!(CLI_USAGE.contains("--remote-debugging-port"));
    }

    #[test]
    fn apply_cli_terminal_workdir_validates_and_fails_closed_on_invalid_dir() {
        let viewport = ViewportSize::new(1440, 900, 1.0);
        let config = BrowserConfig {
            execution_mode: ExecutionMode::Headless,
            ..BrowserConfig::default()
        };

        // Omitting --terminal-workdir succeeds in all feature builds (Noop on desktop, Disabled on minimal).
        let default_app = BrowserApp::new(AppHostTarget::Desktop, config.clone(), viewport);
        assert!(apply_cli_terminal_workdir(default_app, None).is_ok());

        // Nonexistent directory must always fail closed.
        let missing_dir = env::temp_dir().join("rust-browser-nonexistent-terminal-workdir-test");
        let _ = std::fs::remove_dir_all(&missing_dir);
        let bad_app = BrowserApp::new(AppHostTarget::Desktop, config.clone(), viewport);
        assert!(apply_cli_terminal_workdir(bad_app, Some(&missing_dir)).is_err());

        // Valid existing directory attaches DesktopOsTerminalRunner when `desktop-profiles` is enabled,
        // and fails closed when `--no-default-features` disables `desktop-profiles`.
        let valid_dir = env::temp_dir();
        let app = BrowserApp::new(AppHostTarget::Desktop, config, viewport);
        let res = apply_cli_terminal_workdir(app, Some(&valid_dir));
        #[cfg(feature = "desktop-profiles")]
        assert!(
            res.is_ok(),
            "valid workdir should attach DesktopOsTerminalRunner"
        );
        #[cfg(not(feature = "desktop-profiles"))]
        assert!(
            res.is_err(),
            "--terminal-workdir must fail closed when desktop-profiles is disabled"
        );
    }

    #[test]
    fn cli_offline_flag_and_http_fetcher_wiring_respect_net_feature() {
        let offline_opts = CliOptions::from_args(["--offline", "--dry-run"])
            .expect("--offline should parse cleanly");
        assert!(offline_opts.offline);
        assert!(CLI_USAGE.contains("--offline"));

        let viewport = ViewportSize::new(1440, 900, 1.0);
        let config = BrowserConfig {
            execution_mode: ExecutionMode::Headless,
            ..BrowserConfig::default()
        };

        let offline_app = configure_http_fetcher(
            BrowserApp::new(AppHostTarget::Desktop, config.clone(), viewport),
            true,
        );
        assert!(
            !offline_app.has_http_fetcher(),
            "--offline must keep HttpFetcher detached"
        );

        let default_app = configure_http_fetcher(
            BrowserApp::new(AppHostTarget::Desktop, config, viewport),
            false,
        );
        #[cfg(feature = "net")]
        assert!(
            default_app.has_http_fetcher(),
            "live PureRustHttpFetcher must be wired when `net` feature is enabled"
        );
        #[cfg(not(feature = "net"))]
        assert!(
            !default_app.has_http_fetcher(),
            "HttpFetcher remains detached when `net` feature is disabled"
        );
    }

    #[cfg(all(
        feature = "gui-wgpu",
        not(any(target_os = "android", target_os = "ios"))
    ))]
    #[test]
    fn desktop_host_applies_all_chrome_render_actions_and_syncs_shell() {
        use browser_app::{PreAuthRequest, desktop_host};
        use browser_core::{ActionSensitivity, ControlMode, HandoffState, TabManager, TrustLevel};
        use browser_ui::{
            ChromeRenderAction, PreAuthDecisionCommand, SafetyPromptActionKind, UiHost,
            WgpuEguiUiHost, WgpuHostConfig,
        };

        let viewport = ViewportSize::new(1440, 900, 1.0);
        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            BrowserConfig {
                execution_mode: ExecutionMode::Gui,
                ..BrowserConfig::default()
            },
            viewport,
        );
        let tab_two_result = app.open_tab("https://www.rust-lang.org");
        assert!(tab_two_result.is_ok());
        let Ok(tab_two) = tab_two_result else {
            return;
        };
        let first_tab = app.tabs().list_tabs()[0].id;

        let mut host = WgpuEguiUiHost::new(WgpuHostConfig {
            initial_viewport: viewport,
            ..WgpuHostConfig::default()
        });
        assert!(desktop_host::drain_bridge_commands(&mut app, &mut host) >= 1);
        assert!(host.attachment_state().is_attached());
        assert!(app.surface_attachment_state().is_attached());

        let mut live_shell = app.ui().clone();

        // 1. SelectTab
        desktop_host::apply_chrome_action(&mut app, &ChromeRenderAction::SelectTab(first_tab));
        desktop_host::sync_shell_from_app(&app, &mut live_shell);
        assert_eq!(app.tabs().active_tab().map(|tab| tab.id), Some(first_tab));
        assert_ne!(first_tab, tab_two);

        // 2. RequestControlMode -> AutonomousAgent
        desktop_host::apply_chrome_action(
            &mut app,
            &ChromeRenderAction::RequestControlMode(ControlMode::AutonomousAgent),
        );
        desktop_host::sync_shell_from_app(&app, &mut live_shell);
        assert_eq!(
            app.orchestrator().handoff().state(),
            HandoffState::Active {
                mode: ControlMode::AutonomousAgent,
            }
        );

        // 3. EmergencyStop
        desktop_host::apply_chrome_action(&mut app, &ChromeRenderAction::EmergencyStop);
        desktop_host::sync_shell_from_app(&app, &mut live_shell);
        assert!(matches!(
            app.orchestrator().handoff().state(),
            HandoffState::WaitingForHuman { .. }
        ));

        // 4. ResolveSafetyPrompt (TakeManualControl)
        desktop_host::apply_chrome_action(
            &mut app,
            &ChromeRenderAction::ResolveSafetyPrompt {
                action: SafetyPromptActionKind::TakeManualControl,
                pre_auth: None,
            },
        );
        desktop_host::sync_shell_from_app(&app, &mut live_shell);
        assert_eq!(
            app.orchestrator().handoff().state(),
            HandoffState::Active {
                mode: ControlMode::HumanGui,
            }
        );

        // 5. ResolveSafetyPrompt (pre-auth AllowOnce) & DismissSafetyPrompt
        let first_eval = app.evaluate_agent_action_pre_auth(PreAuthRequest::new(
            "https://shop.example",
            "form.submit",
            ActionSensitivity::FormSubmission,
            TrustLevel::ExternalToolOutput,
            "Submit checkout form",
        ));
        assert!(first_eval.is_ok());
        assert!(app.ui().active_safety_prompt().is_some());

        desktop_host::apply_chrome_action(
            &mut app,
            &ChromeRenderAction::ResolveSafetyPrompt {
                action: SafetyPromptActionKind::Approve,
                pre_auth: Some(PreAuthDecisionCommand::AllowOnce),
            },
        );
        desktop_host::sync_shell_from_app(&app, &mut live_shell);
        assert!(app.ui().active_safety_prompt().is_none());
        assert!(live_shell.active_safety_prompt().is_none());

        let second_eval = app.evaluate_agent_action_pre_auth(PreAuthRequest::new(
            "https://shop.example",
            "payment.confirm",
            ActionSensitivity::FormSubmission,
            TrustLevel::ExternalToolOutput,
            "Confirm payment",
        ));
        assert!(second_eval.is_ok());
        assert!(app.ui().active_safety_prompt().is_some());

        desktop_host::apply_chrome_action(&mut app, &ChromeRenderAction::DismissSafetyPrompt);
        desktop_host::sync_shell_from_app(&app, &mut live_shell);
        assert!(app.ui().active_safety_prompt().is_none());
        assert!(live_shell.active_safety_prompt().is_none());
    }
}
