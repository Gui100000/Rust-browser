//! Thin desktop CLI entrypoint for `Gui100000/Rust-browser`.
//!
//! Initializes [`browser_app::BrowserApp`] in [`browser_core::ExecutionMode::Gui`] by default,
//! or in [`browser_core::ExecutionMode::Headless`] when `--headless` is passed (or when live
//! transport flags are passed without an explicit `--gui`), and prints a structured
//! initialization summary.
//!
//! Live loopback transports (`--mcp-stdio`, `--mcp-http`, `--remote-debugging-port`) can be
//! combined freely with each other and with `--gui`, sharing a single
//! [`browser_app::BrowserAppSession`] so `RedbTabManager`, `OsKeyringVault`, and live GUI state
//! stay synchronized in one process. When `--mcp-stdio` is active, all startup and diagnostic
//! messages are routed strictly to `stderr`.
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

mod cli;
mod main_bin;
mod profile_bootstrap;
mod updater;

use std::env;
#[cfg(feature = "updater")]
use std::path::Path;
use std::path::PathBuf;
use std::process::ExitCode;

use browser_core::ViewportSize;
use cli::CliOptions;
use main_bin::commands::try_handle_early_cli_command;
use main_bin::formatting::emit_startup_summary;
use main_bin::profile_launch::{
    apply_cli_startup_urls, initialize_browser_app, run_bookmark_migration_cli,
};
use main_bin::runtime::run_live_session;

fn main() -> ExitCode {
    let options = match CliOptions::from_args(env::args().skip(1)) {
        Ok(opts) => opts,
        Err(err) => {
            eprintln!("Rust-browser CLI error: {err}");
            return ExitCode::FAILURE;
        }
    };
    run_with_options(options, env::current_exe().ok(), None)
}

pub(crate) fn run_with_options(
    options: CliOptions,
    current_exe: Option<PathBuf>,
    default_profile_override: Option<PathBuf>,
) -> ExitCode {
    if let Some(code) = try_handle_early_cli_command(&options) {
        return code;
    }

    let is_bookmark_cli = options.import_bookmarks.is_some() || options.export_bookmarks.is_some();

    #[cfg(feature = "updater")]
    let pending_upgrade_exe = match main_bin::commands::begin_upgrade_boot_check(
        &options,
        current_exe.as_deref(),
        is_bookmark_cli,
    ) {
        Ok(pending) => pending,
        Err(code) => return code,
    };

    #[cfg(feature = "updater")]
    let backup_marker_exe: Option<&Path> = pending_upgrade_exe
        .as_deref()
        .or_else(|| is_bookmark_cli.then_some(current_exe.as_deref()).flatten());

    let initial_viewport = ViewportSize::new(1440, 900, 1.0);
    let mut initialized = match initialize_browser_app(
        &options,
        current_exe.as_ref(),
        default_profile_override,
        initial_viewport,
        #[cfg(feature = "updater")]
        backup_marker_exe,
    ) {
        Ok(initialized) => initialized,
        Err(code) => return code,
    };

    if is_bookmark_cli {
        return run_bookmark_migration_cli(&mut initialized.app, &options);
    }

    if let Err(err) = apply_cli_startup_urls(
        &mut initialized.app,
        &initialized.config,
        &options.startup_urls,
    ) {
        eprintln!("Rust-browser CLI error: {err}");
        return ExitCode::FAILURE;
    }

    let summary = initialized.app.status_summary();
    emit_startup_summary(&options, &summary);

    run_live_session(
        initialized.app,
        &initialized.config,
        &options,
        initialized.profile_dir.as_ref(),
        initial_viewport,
        #[cfg(feature = "updater")]
        current_exe,
        #[cfg(feature = "updater")]
        pending_upgrade_exe,
    )
}
