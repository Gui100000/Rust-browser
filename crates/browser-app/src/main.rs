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

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::env;
use std::io;
use std::process::ExitCode;

use agent_mcp::JsonRpcFraming;
use browser_app::{AppHostTarget, BrowserApp, default_mcp_stdio_config, parse_mcp_framing};
use browser_core::{BrowserConfig, ExecutionMode, ViewportSize};
use browser_ui::LayoutMode;

const CLI_USAGE: &str = "\
Usage: browser-app [OPTIONS]

Options:
  --gui                              Launch in desktop GUI mode (default; requires --features gui-wgpu)
  --headless                         Launch in Headless Grounding mode
  --dry-run                          Initialize BrowserApp without entering GUI or MCP stdio loop
  --mcp-stdio                        Serve MCP 2026-07-28 JSON-RPC 2.0 over stdin/stdout (Headless)
  --mcp-framing <MODE>               Wire framing for --mcp-stdio: auto (default), ndjson, content-length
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

/// Parsed CLI options for the desktop `browser-app` binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CliOptions {
    mode: ExecutionMode,
    dry_run: bool,
    show_help: bool,
    mcp_stdio: bool,
    mcp_framing: JsonRpcFraming,
}

impl CliOptions {
    fn from_args<I, S>(args: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut mode = ExecutionMode::Gui;
        let mut dry_run = false;
        let mut show_help = false;
        let mut mcp_stdio = false;
        let mut mcp_framing = JsonRpcFraming::AutoDetect;

        let mut iter = args.into_iter();
        while let Some(arg) = iter.next() {
            let text = arg.as_ref();
            if let Some(value) = text.strip_prefix("--mcp-framing=") {
                mcp_framing = parse_mcp_framing(value)?;
                continue;
            }
            match text {
                "--gui" => mode = ExecutionMode::Gui,
                "--headless" => mode = ExecutionMode::Headless,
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
                unexpected => {
                    return Err(format!(
                        "unexpected argument '{unexpected}'; run with --help to see supported options"
                    ));
                }
            }
        }

        if mcp_stdio {
            mode = ExecutionMode::Headless;
        }

        Ok(Self {
            mode,
            dry_run,
            show_help,
            mcp_stdio,
            mcp_framing,
        })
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

    let mut app = BrowserApp::new(AppHostTarget::Desktop, config, initial_viewport);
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
        return desktop_host::run_desktop_gui(&mut app, initial_viewport, options.dry_run);
    }

    ExitCode::SUCCESS
}

#[cfg(all(
    feature = "gui-wgpu",
    not(any(target_os = "android", target_os = "ios"))
))]
mod desktop_host {
    use std::process::ExitCode;

    use browser_app::BrowserApp;
    use browser_app::desktop_dispatch::{drain_bridge_commands, process_desktop_frame};
    use browser_core::ViewportSize;
    use browser_ui::{WgpuEguiUiHost, WgpuHostConfig};

    /// Returns `true` when the current desktop environment appears to provide a display server.
    fn has_desktop_display_server() -> bool {
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some()
        }
        #[cfg(not(all(unix, not(target_os = "macos"))))]
        {
            true
        }
    }

    /// Initializes the persistent main-thread [`WgpuEguiUiHost`], drains initial host bridge
    /// commands, and launches the desktop `winit` event loop when not in dry-run mode and a
    /// display server is available.
    pub(crate) fn run_desktop_gui(
        app: &mut BrowserApp,
        initial_viewport: ViewportSize,
        dry_run: bool,
    ) -> ExitCode {
        let mut host = WgpuEguiUiHost::new(WgpuHostConfig {
            initial_viewport,
            ..WgpuHostConfig::default()
        });
        let _ = drain_bridge_commands(app, &mut host);

        if dry_run {
            return ExitCode::SUCCESS;
        }

        if !has_desktop_display_server() {
            eprintln!(
                "Rust-browser desktop GUI could not open a window: no desktop display server was detected (DISPLAY and WAYLAND_DISPLAY are unset).\n\
                 Start inside a graphical session, pass --headless for Headless Grounding mode, or pass --dry-run to validate startup."
            );
            return ExitCode::FAILURE;
        }

        let mut live_shell = app.ui().clone();
        match host.run_desktop_event_loop(&mut live_shell, |shell, actions| {
            process_desktop_frame(app, shell, actions);
        }) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("Rust-browser desktop GUI host exited without window: {err}");
                ExitCode::FAILURE
            }
        }
    }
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
                dry_run: false,
                show_help: false,
                mcp_stdio: false,
                mcp_framing: JsonRpcFraming::AutoDetect,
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

        let positional_err = CliOptions::from_args(["unexpected-arg"])
            .expect_err("positional args must return Err");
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
                dry_run: false,
                show_help: false,
                mcp_stdio: true,
                mcp_framing: JsonRpcFraming::AutoDetect,
            })
        );

        let stdio_overrides_gui =
            CliOptions::from_args(["--gui", "--mcp-stdio", "--mcp-framing", "ndjson"]);
        assert_eq!(
            stdio_overrides_gui,
            Ok(CliOptions {
                mode: ExecutionMode::Headless,
                dry_run: false,
                show_help: false,
                mcp_stdio: true,
                mcp_framing: JsonRpcFraming::NewlineDelimited,
            })
        );

        let equals_syntax =
            CliOptions::from_args(["--mcp-stdio", "--mcp-framing=content-length", "--dry-run"]);
        assert_eq!(
            equals_syntax,
            Ok(CliOptions {
                mode: ExecutionMode::Headless,
                dry_run: true,
                show_help: false,
                mcp_stdio: true,
                mcp_framing: JsonRpcFraming::ContentLength,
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

    #[cfg(all(
        feature = "gui-wgpu",
        not(any(target_os = "android", target_os = "ios"))
    ))]
    #[test]
    fn desktop_host_applies_all_chrome_render_actions_and_syncs_shell() {
        use browser_app::PreAuthRequest;
        use browser_app::desktop_dispatch::{
            apply_chrome_action, drain_bridge_commands, sync_shell_from_app,
        };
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
        assert!(drain_bridge_commands(&mut app, &mut host) >= 1);
        assert!(host.attachment_state().is_attached());
        assert!(app.surface_attachment_state().is_attached());

        let mut live_shell = app.ui().clone();

        // 1. SelectTab
        apply_chrome_action(
            &mut app,
            &mut live_shell,
            &ChromeRenderAction::SelectTab(first_tab),
        );
        sync_shell_from_app(&app, &mut live_shell);
        assert_eq!(app.tabs().active_tab().map(|tab| tab.id), Some(first_tab));
        assert_ne!(first_tab, tab_two);

        // 2. RequestControlMode -> AutonomousAgent
        apply_chrome_action(
            &mut app,
            &mut live_shell,
            &ChromeRenderAction::RequestControlMode(ControlMode::AutonomousAgent),
        );
        sync_shell_from_app(&app, &mut live_shell);
        assert_eq!(
            app.orchestrator().handoff().state(),
            HandoffState::Active {
                mode: ControlMode::AutonomousAgent,
            }
        );

        // 3. EmergencyStop
        apply_chrome_action(
            &mut app,
            &mut live_shell,
            &ChromeRenderAction::EmergencyStop,
        );
        sync_shell_from_app(&app, &mut live_shell);
        assert!(matches!(
            app.orchestrator().handoff().state(),
            HandoffState::WaitingForHuman { .. }
        ));

        // 4. ResolveSafetyPrompt (TakeManualControl)
        apply_chrome_action(
            &mut app,
            &mut live_shell,
            &ChromeRenderAction::ResolveSafetyPrompt {
                action: SafetyPromptActionKind::TakeManualControl,
                pre_auth: None,
            },
        );
        sync_shell_from_app(&app, &mut live_shell);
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

        apply_chrome_action(
            &mut app,
            &mut live_shell,
            &ChromeRenderAction::ResolveSafetyPrompt {
                action: SafetyPromptActionKind::Approve,
                pre_auth: Some(PreAuthDecisionCommand::AllowOnce),
            },
        );
        sync_shell_from_app(&app, &mut live_shell);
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

        apply_chrome_action(
            &mut app,
            &mut live_shell,
            &ChromeRenderAction::DismissSafetyPrompt,
        );
        sync_shell_from_app(&app, &mut live_shell);
        assert!(app.ui().active_safety_prompt().is_none());
        assert!(live_shell.active_safety_prompt().is_none());
    }
}
