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

mod profile_bootstrap;
mod updater;

use std::env;
use std::io;
use std::net::SocketAddr;
#[cfg(feature = "updater")]
use std::path::Path;
use std::path::PathBuf;
use std::process::ExitCode;
#[cfg(all(
    feature = "gui-wgpu",
    not(any(target_os = "android", target_os = "ios"))
))]
use std::sync::Arc;

use agent_mcp::JsonRpcFraming;
use browser_app::{
    AppHostTarget, BrowserApp, LaunchSecretSource, ProfileBootstrapOptions, ResolvedLaunchSecret,
    RuntimeLaunchSecretFile, TlsProviderProfile, default_cdp_server_config_with_secret,
    default_mcp_http_config_with_secret, default_mcp_stdio_config,
    format_loopback_auth_stderr_notice, parse_loopback_socket_addr, parse_mcp_framing,
    parse_remote_debugging_port, parse_transport_trust_ceiling, resolve_launch_secret,
    runtime_auth_file_path, write_runtime_launch_secret_file,
};
use browser_core::{BrowserConfig, ExecutionMode, TrustLevel, ViewportSize};
use browser_ui::LayoutMode;
#[cfg(all(test, unix, feature = "persistence"))]
use profile_bootstrap::configure_desktop_subsystems;
use profile_bootstrap::{
    apply_cli_terminal_workdir, attach_desktop_keyring, configure_http_fetcher,
    resolve_desktop_startup_homepage, resolve_profile_dir, sanitize_cli_diagnostic_token,
    validate_profile_dir_arg, validate_profile_dir_path, validate_terminal_workdir_arg,
};
use updater::CliUpdateChannel;

const CLI_USAGE: &str = "\
Usage: browser-app [OPTIONS]

Options:
  --gui                              Launch in desktop GUI mode (default; requires --features gui-wgpu)
  --headless                         Launch in Headless Grounding mode
  --offline                          Disable live HTTP/HTTPS fetching and use offline fallback pages
  --experimental-pure-rust-tls       Opt into experimental Pure-Rust TLS (rustls-rustcrypto) on non-production builds (requires net)
  --dry-run                          Initialize BrowserApp without entering GUI or transport server loops
  --profile-dir <PATH>               Use a custom profile directory for config.toml, tabs.redb, audit.redb, and profile.redb (requires persistence)
  --mcp-stdio                        Serve MCP 2026-07-28 JSON-RPC 2.0 over stdin/stdout (combinable with --gui, --mcp-http, and --remote-debugging-port)
  --mcp-framing <MODE>               Wire framing for --mcp-stdio: auto (default), ndjson, content-length
  --mcp-http <ADDR>                  Serve loopback Streamable-HTTP MCP 2026-07-28 on <ADDR> (e.g. 127.0.0.1:8787; bearer auth via RUST_BROWSER_LAUNCH_SECRET or auto-generated token file)
  --remote-debugging-port <PORT>     Serve loopback CDP discovery & WebSocket on 127.0.0.1:<PORT> (1..=65535; bearer auth via RUST_BROWSER_LAUNCH_SECRET or auto-generated token file)
  --transport-trust-ceiling <LEVEL>  Opt-in wire transport trust ceiling: untrusted (default), external, user-direct
  --js-worker                        Run the isolated Pure-Rust boa_engine JS worker loop over stdin/stdout
  --terminal-workdir <PATH>          Opt-in desktop HITL terminal allowlisted working directory (requires desktop-profiles)
  --check-update                     Check for a signed update manifest on the selected channel (requires updater,net)
  --apply-update                     Download, verify, stage, and atomically apply a signed desktop update (requires updater,net)
  --rollback-update                  Restore the previous desktop binary backup (<exe>.old) and clear any pending-upgrade marker
  --update-channel <CHANNEL>         Release channel for updates: stable (default) or prerelease
  -V, --version                      Print version and target triple and exit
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

const fn format_tls_profile(profile: TlsProviderProfile) -> &'static str {
    match profile {
        TlsProviderProfile::PureRustOfflineDefault => "PureRustOfflineDefault",
        TlsProviderProfile::PureRustRustCryptoExperimental => "PureRustRustCryptoExperimental",
        TlsProviderProfile::AuditedPostQuantumExternal => "AuditedPostQuantumExternal",
    }
}

fn emit_status_line(use_stderr: bool, line: &str) {
    if use_stderr {
        eprintln!("{line}");
    } else {
        println!("{line}");
    }
}

/// Parsed CLI options for the desktop `browser-app` binary.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CliOptions {
    mode: ExecutionMode,
    mode_explicit: bool,
    offline: bool,
    experimental_pure_rust_tls: bool,
    dry_run: bool,
    show_help: bool,
    show_version: bool,
    check_update: bool,
    apply_update: bool,
    rollback_update: bool,
    update_channel: CliUpdateChannel,
    profile_dir: Option<PathBuf>,
    mcp_stdio: bool,
    mcp_framing: JsonRpcFraming,
    mcp_http: Option<SocketAddr>,
    remote_debugging_port: Option<u16>,
    transport_trust_ceiling: Option<TrustLevel>,
    js_worker: bool,
    terminal_workdir: Option<PathBuf>,
}

impl CliOptions {
    fn from_args<I, S>(args: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut mode = ExecutionMode::Gui;
        let mut mode_explicit = false;
        let mut offline = false;
        let mut experimental_pure_rust_tls = false;
        let mut dry_run = false;
        let mut show_help = false;
        let mut show_version = false;
        let mut check_update = false;
        let mut apply_update = false;
        let mut rollback_update = false;
        let mut update_channel = CliUpdateChannel::Stable;
        let mut profile_dir: Option<PathBuf> = None;
        let mut mcp_stdio = false;
        let mut mcp_framing = JsonRpcFraming::AutoDetect;
        let mut mcp_http: Option<SocketAddr> = None;
        let mut remote_debugging_port: Option<u16> = None;
        let mut transport_trust_ceiling: Option<TrustLevel> = None;
        let mut js_worker = false;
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
            if let Some(value) = text.strip_prefix("--transport-trust-ceiling=") {
                transport_trust_ceiling = Some(parse_transport_trust_ceiling(value)?);
                continue;
            }
            if let Some(value) = text.strip_prefix("--terminal-workdir=") {
                terminal_workdir = Some(validate_terminal_workdir_arg(value)?);
                continue;
            }
            if let Some(value) = text.strip_prefix("--profile-dir=") {
                profile_dir = Some(validate_profile_dir_arg(value)?);
                continue;
            }
            if let Some(value) = text.strip_prefix("--update-channel=") {
                update_channel = value.parse::<CliUpdateChannel>()?;
                continue;
            }
            match text {
                "--gui" => {
                    mode = ExecutionMode::Gui;
                    mode_explicit = true;
                }
                "--headless" => {
                    mode = ExecutionMode::Headless;
                    mode_explicit = true;
                }
                "--offline" => offline = true,
                "--experimental-pure-rust-tls" => experimental_pure_rust_tls = true,
                "--dry-run" => dry_run = true,
                "--help" | "-h" => show_help = true,
                "--version" | "-V" => show_version = true,
                "--check-update" => check_update = true,
                "--apply-update" => apply_update = true,
                "--rollback-update" => rollback_update = true,
                "--mcp-stdio" => mcp_stdio = true,
                "--js-worker" => js_worker = true,
                "--profile-dir" => {
                    let Some(next) = iter.next() else {
                        return Err(
                            "missing value for --profile-dir; expected a directory path".to_owned()
                        );
                    };
                    profile_dir = Some(validate_profile_dir_arg(next.as_ref())?);
                }
                "--update-channel" => {
                    let Some(next) = iter.next() else {
                        return Err(
                            "missing value for --update-channel; expected 'stable' or 'prerelease'"
                                .to_owned(),
                        );
                    };
                    update_channel = next.as_ref().parse::<CliUpdateChannel>()?;
                }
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
                "--transport-trust-ceiling" => {
                    let Some(next) = iter.next() else {
                        return Err(
                            "missing value for --transport-trust-ceiling; expected one of: untrusted, external, user-direct"
                                .to_owned(),
                        );
                    };
                    transport_trust_ceiling = Some(parse_transport_trust_ceiling(next.as_ref())?);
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

        if offline && experimental_pure_rust_tls {
            return Err(
                "--experimental-pure-rust-tls cannot be combined with --offline; choose either offline mode or explicit experimental TLS opt-in on a non-production build"
                    .to_owned(),
            );
        }

        if js_worker && (mcp_stdio || mcp_http.is_some() || remote_debugging_port.is_some()) {
            return Err(
                "--js-worker cannot be combined with --mcp-stdio, --mcp-http, or --remote-debugging-port"
                    .to_owned(),
            );
        }

        if !mode_explicit && (mcp_stdio || mcp_http.is_some() || remote_debugging_port.is_some()) {
            mode = ExecutionMode::Headless;
            mode_explicit = true;
        }

        Ok(Self {
            mode,
            mode_explicit,
            offline,
            experimental_pure_rust_tls,
            dry_run,
            show_help,
            show_version,
            check_update,
            apply_update,
            rollback_update,
            update_channel,
            profile_dir,
            mcp_stdio,
            mcp_framing,
            mcp_http,
            remote_debugging_port,
            transport_trust_ceiling,
            js_worker,
            terminal_workdir,
        })
    }
}

#[cfg(feature = "updater")]
fn complete_healthy_startup(current_exe: Option<&Path>, pending_upgrade_exe: Option<&Path>) {
    if let Some(exe_path) = pending_upgrade_exe {
        if let Err(err) = updater::complete_upgrade_boot_check(exe_path) {
            eprintln!("Rust-browser notice: failed to clear pending-upgrade state: {err}");
        }
    } else if let Some(exe_path) = current_exe {
        updater::cleanup_stale_rollback_temp_files(exe_path);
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
    run_with_options(options, env::current_exe().ok(), None)
}

fn run_with_options(
    options: CliOptions,
    current_exe: Option<PathBuf>,
    default_profile_override: Option<PathBuf>,
) -> ExitCode {
    if options.show_help {
        println!("{CLI_USAGE}");
        return ExitCode::SUCCESS;
    }

    if options.show_version {
        println!("{}", updater::format_version_banner());
        return ExitCode::SUCCESS;
    }

    if options.js_worker {
        #[cfg(all(feature = "js", not(any(target_os = "android", target_os = "ios"))))]
        {
            return match web_engine::js::run_js_worker_stdio() {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) if err.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("Rust-browser JS worker error: {err}");
                    ExitCode::FAILURE
                }
            };
        }

        #[cfg(not(all(feature = "js", not(any(target_os = "android", target_os = "ios")))))]
        {
            eprintln!(
                "Rust-browser JS worker mode is unavailable because the `js` feature is disabled or this host target is mobile."
            );
            return ExitCode::FAILURE;
        }
    }

    if options.rollback_update {
        return match updater::handle_cli_rollback_command() {
            Ok(message) => {
                println!("{message}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("Rust-browser rollback error: {err}");
                ExitCode::FAILURE
            }
        };
    }

    if options.check_update || options.apply_update {
        if options.offline {
            let flag = if options.apply_update {
                "--apply-update"
            } else {
                "--check-update"
            };
            eprintln!(
                "Rust-browser updater error: {flag} cannot run while --offline is enabled because checking or downloading updates requires network access. Re-run without --offline, or use --rollback-update for local rollback."
            );
            return ExitCode::FAILURE;
        }
        return match updater::handle_cli_update_command(
            options.apply_update,
            options.update_channel,
            options.experimental_pure_rust_tls,
        ) {
            Ok(message) => {
                println!("{message}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("Rust-browser updater error: {err}");
                ExitCode::FAILURE
            }
        };
    }

    #[cfg(feature = "updater")]
    let pending_upgrade_exe: Option<PathBuf> = if options.dry_run {
        None
    } else if let Some(ref exe_path) = current_exe {
        match updater::begin_upgrade_boot_check(exe_path) {
            Ok(updater::UpgradeBootStatus::None) => None,
            Ok(updater::UpgradeBootStatus::PendingVerification(_)) => Some(exe_path.clone()),
            Ok(updater::UpgradeBootStatus::RolledBack {
                failed_version,
                previous_version,
                restored_profile_files,
            }) => {
                if restored_profile_files.is_empty() {
                    eprintln!(
                        "Rust-browser detected a failed startup after upgrading to {failed_version} and automatically restored the previous version ({previous_version}). Please relaunch browser-app."
                    );
                } else {
                    let restored_list = restored_profile_files
                        .iter()
                        .map(|path| format!("'{}'", path.display()))
                        .collect::<Vec<_>>()
                        .join(", ");
                    eprintln!(
                        "Rust-browser detected a failed startup after upgrading to {failed_version} and automatically restored the previous version ({previous_version}) along with pre-upgrade profile snapshots ({restored_list}). Please relaunch browser-app."
                    );
                }
                return ExitCode::FAILURE;
            }
            Err(err) => {
                eprintln!("Rust-browser upgrade recovery error: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };

    let explicit_profile = options.profile_dir.is_some();
    let resolved_profile = if let Some(explicit) = options.profile_dir.as_deref() {
        resolve_profile_dir(Some(explicit))
    } else if let Some(default_override) = default_profile_override {
        validate_profile_dir_path(&default_override).map(|()| default_override)
    } else {
        resolve_profile_dir(None)
    };
    let profile_dir = match resolved_profile {
        Ok(dir) => Some(dir),
        Err(err) if explicit_profile => {
            eprintln!("Rust-browser CLI error: {err}");
            return ExitCode::FAILURE;
        }
        Err(err) => {
            eprintln!(
                "Rust-browser warning: could not use the default profile directory ({err}). \
                 Starting with temporary default settings that will not be saved on exit. \
                 Fix the directory path or pass --profile-dir <PATH> to use a custom profile."
            );
            None
        }
    };

    let initial_viewport = ViewportSize::new(1440, 900, 1.0);
    let (app, config) = if let Some(ref dir) = profile_dir {
        let bootstrap_opts = ProfileBootstrapOptions {
            strict_lock: explicit_profile,
            require_persistence: explicit_profile,
            execution_mode_override: options.mode_explicit.then_some(options.mode),
            offline: options.offline,
            session_id: "desktop-profile".to_owned(),
            ensure_initial_tab: true,
            apply_desktop_homepage_default: true,
            js_worker_executable: current_exe.clone(),
        };
        #[cfg(feature = "desktop-keyring")]
        let open_result = match BrowserApp::open_with_profile_and_os_keyring(
            AppHostTarget::Desktop,
            dir,
            initial_viewport,
            &bootstrap_opts,
        ) {
            Ok(opened) => Ok((opened, true)),
            Err(bootstrap_err) if bootstrap_err.error.to_string().contains("OS keyring") => {
                #[cfg(feature = "updater")]
                if let Some(ref exe_path) = pending_upgrade_exe
                    && !bootstrap_err.migrated_backups.is_empty()
                {
                    let records: Vec<updater::MigratedStateBackup> = bootstrap_err
                        .migrated_backups
                        .iter()
                        .map(|(target_path, backup_path)| updater::MigratedStateBackup {
                            target_path: target_path.clone(),
                            backup_path: backup_path.clone(),
                        })
                        .collect();
                    if let Err(record_err) =
                        updater::record_migrated_state_backups(exe_path, &records)
                    {
                        eprintln!(
                            "Rust-browser warning: failed to record migrated profile backups after keyring notice: {record_err}"
                        );
                    }
                }
                eprintln!(
                    "Rust-browser notice: desktop OS keyring is unavailable; continuing with an in-memory OAuth and cookie vault for this session (saved OAuth secrets and cookies will not be loaded or written to disk)."
                );
                BrowserApp::open_with_profile(
                    AppHostTarget::Desktop,
                    dir,
                    initial_viewport,
                    &bootstrap_opts,
                )
                .map(|opened| (opened, false))
            }
            Err(bootstrap_err) => Err(bootstrap_err),
        };
        #[cfg(not(feature = "desktop-keyring"))]
        let open_result = BrowserApp::open_with_profile(
            AppHostTarget::Desktop,
            dir,
            initial_viewport,
            &bootstrap_opts,
        )
        .map(|opened| (opened, false));

        let ((app, report), _keyring_attached_before_hydration) = match open_result {
            Ok(opened) => opened,
            Err(bootstrap_err) => {
                #[cfg(feature = "updater")]
                if let Some(ref exe_path) = pending_upgrade_exe
                    && !bootstrap_err.migrated_backups.is_empty()
                {
                    let records: Vec<updater::MigratedStateBackup> = bootstrap_err
                        .migrated_backups
                        .iter()
                        .map(|(target_path, backup_path)| updater::MigratedStateBackup {
                            target_path: target_path.clone(),
                            backup_path: backup_path.clone(),
                        })
                        .collect();
                    if let Err(record_err) =
                        updater::record_migrated_state_backups(exe_path, &records)
                    {
                        eprintln!(
                            "Rust-browser warning: failed to record migrated profile backups after bootstrap error: {record_err}"
                        );
                    }
                }
                let err_text = bootstrap_err.to_string();
                if err_text.contains("failed to open profile")
                    || err_text.contains("profile directory")
                    || err_text.contains("durable profile persistence")
                {
                    eprintln!("Rust-browser profile error: {bootstrap_err}");
                } else {
                    eprintln!(
                        "Rust-browser config error for '{}': {bootstrap_err}",
                        dir.join("config.toml").display()
                    );
                }
                return ExitCode::FAILURE;
            }
        };

        if report.config_migrated
            && let Some(ref backup) = report.config_backup_path
        {
            eprintln!(
                "Rust-browser migrated '{}' to schema_version {} (backup saved at '{}')",
                report.config_path.display(),
                report.config_schema_version,
                backup.display()
            );
            #[cfg(feature = "updater")]
            if let Some(ref exe_path) = pending_upgrade_exe {
                let record = updater::MigratedStateBackup {
                    target_path: report.config_path.clone(),
                    backup_path: backup.clone(),
                };
                if let Err(err) = updater::record_migrated_state_backups(exe_path, &[record]) {
                    eprintln!(
                        "Rust-browser warning: failed to record migrated config backup in pending-upgrade marker: {err}"
                    );
                }
            }
        }

        #[cfg(feature = "updater")]
        if let Some(ref exe_path) = pending_upgrade_exe
            && !report.store_backups.is_empty()
        {
            let records: Vec<updater::MigratedStateBackup> = report
                .store_backups
                .iter()
                .map(|(target_path, backup_path)| updater::MigratedStateBackup {
                    target_path: target_path.clone(),
                    backup_path: backup_path.clone(),
                })
                .collect();
            if let Err(err) = updater::record_migrated_state_backups(exe_path, &records) {
                eprintln!(
                    "Rust-browser warning: failed to record migrated profile store backups in pending-upgrade marker: {err}"
                );
            }
        }

        for warning in &report.warnings {
            eprintln!("Rust-browser notice: {warning}");
        }

        let resolved_config = app.config().clone();
        (app, resolved_config)
    } else {
        let mut config = BrowserConfig::default();
        if options.mode_explicit {
            config.execution_mode = options.mode;
        }
        resolve_desktop_startup_homepage(&mut config, false, options.offline);
        let mut app = BrowserApp::new(AppHostTarget::Desktop, config.clone(), initial_viewport);
        if let Some(ref exe_path) = current_exe {
            app = app.with_js_worker_executable(exe_path.clone());
        }
        let app = match attach_desktop_keyring(app) {
            Ok(wired) => wired,
            Err(err) => {
                eprintln!("Rust-browser profile error: {err}");
                return ExitCode::FAILURE;
            }
        };
        (app, config)
    };
    let app = match configure_http_fetcher(app, options.offline, options.experimental_pure_rust_tls)
    {
        Ok(configured) => configured,
        Err(err) => {
            eprintln!("Rust-browser TLS policy error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let app = match apply_cli_terminal_workdir(app, options.terminal_workdir.as_deref()) {
        Ok(configured) => configured,
        Err(err) => {
            eprintln!("Rust-browser CLI error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let summary = app.status_summary();
    let use_stderr = options.mcp_stdio;
    let has_network_transports =
        options.mcp_http.is_some() || options.remote_debugging_port.is_some();

    if options.mcp_stdio {
        emit_status_line(
            true,
            &format!(
                "Rust-browser MCP stdio initialized | host={} mode={} framing={:?} tabs={} desktop_profiles={} tls={} handoff=\"{}\"",
                format_host_target(summary.host_target),
                format_execution_mode(summary.execution_mode),
                options.mcp_framing,
                summary.active_tab_count,
                summary.desktop_profiles_enabled,
                format_tls_profile(summary.tls_provider_profile),
                summary.handoff_badge,
            ),
        );
    }
    if has_network_transports {
        let mcp_http_label = options.mcp_http.map_or_else(
            || "disabled".to_owned(),
            |addr| format!("http://{addr}/mcp"),
        );
        let cdp_label = options.remote_debugging_port.map_or_else(
            || "disabled".to_owned(),
            |port| format!("http://127.0.0.1:{port}/json/version"),
        );
        emit_status_line(
            use_stderr,
            &format!(
                "Rust-browser live loopback transports initialized | host={} mode={} mcp_http=\"{}\" cdp=\"{}\" tabs={} tls={} handoff=\"{}\"",
                format_host_target(summary.host_target),
                format_execution_mode(summary.execution_mode),
                mcp_http_label,
                cdp_label,
                summary.active_tab_count,
                format_tls_profile(summary.tls_provider_profile),
                summary.handoff_badge,
            ),
        );
    }
    if !options.mcp_stdio && !has_network_transports {
        emit_status_line(
            false,
            &format!(
                "Rust-browser initialized | host={} mode={} layout=\"{}\" tabs={} desktop_profiles={} tls={} handoff=\"{}\"",
                format_host_target(summary.host_target),
                format_execution_mode(summary.execution_mode),
                format_layout_mode(summary.layout_mode),
                summary.active_tab_count,
                summary.desktop_profiles_enabled,
                format_tls_profile(summary.tls_provider_profile),
                summary.handoff_badge,
            ),
        );
    }

    #[cfg(not(all(
        feature = "gui-wgpu",
        not(any(target_os = "android", target_os = "ios"))
    )))]
    if config.execution_mode == ExecutionMode::Gui && !options.dry_run {
        eprintln!(
            "Rust-browser desktop GUI mode is unavailable because `gui-wgpu` is not enabled in this build.\n\
             Rebuild with GUI support: cargo run -p browser-app --features gui-wgpu -- --gui\n\
             Or run in headless mode:  cargo run -p browser-app -- --headless"
        );
        return ExitCode::FAILURE;
    }

    if options.dry_run {
        #[cfg(all(
            feature = "gui-wgpu",
            not(any(target_os = "android", target_os = "ios"))
        ))]
        if config.execution_mode == ExecutionMode::Gui {
            let mut dry_app = app;
            return browser_app::desktop_host::run_desktop_gui(
                &mut dry_app,
                initial_viewport,
                true,
                None,
            );
        }
        return ExitCode::SUCCESS;
    }

    let session = app.into_live_session();
    let resolved_launch_secret = if has_network_transports {
        match resolve_launch_secret() {
            Ok(resolved) => Some(resolved),
            Err(err) => {
                eprintln!("Rust-browser loopback auth error: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };

    let resolved_operator_control_secret = if options.mcp_http.is_some() {
        match ResolvedLaunchSecret::resolve_operator_control(
            resolved_launch_secret.as_ref().map(|r| &r.secret),
        ) {
            Ok(resolved) => Some(resolved),
            Err(err) => {
                eprintln!("Rust-browser operator control auth error: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };

    let mcp_cfg = options.mcp_http.map(|addr| {
        let mut cfg = match resolved_launch_secret.as_ref() {
            Some(resolved) => default_mcp_http_config_with_secret(addr, resolved.secret.clone()),
            None => browser_app::default_mcp_http_config(addr),
        };
        if let Some(ref operator_resolved) = resolved_operator_control_secret {
            cfg = cfg.with_operator_control_secret(operator_resolved.secret.clone());
        }
        if let Some(ceiling) = options.transport_trust_ceiling {
            cfg.max_trust_level = ceiling;
        }
        cfg
    });
    let cdp_cfg = match options.remote_debugging_port {
        Some(port) => {
            let cfg_res = match resolved_launch_secret.as_ref() {
                Some(resolved) => {
                    default_cdp_server_config_with_secret(port, resolved.secret.clone())
                }
                None => browser_app::default_cdp_server_config(port),
            };
            match cfg_res {
                Ok(mut cfg) => {
                    if let Some(ceiling) = options.transport_trust_ceiling {
                        cfg.max_trust_level = ceiling;
                    }
                    Some(cfg)
                }
                Err(err) => {
                    eprintln!("Rust-browser CLI error: {err}");
                    return ExitCode::FAILURE;
                }
            }
        }
        None => None,
    };

    let mut _runtime_secret_file: Option<RuntimeLaunchSecretFile> = None;
    let mut _runtime_operator_secret_file: Option<RuntimeLaunchSecretFile> = None;
    let live_handles = if mcp_cfg.is_some() || cdp_cfg.is_some() {
        match session.start_live_transports(mcp_cfg, cdp_cfg) {
            Ok(handles) => {
                let runtime_dir = profile_dir.clone().unwrap_or_else(|| {
                    env::temp_dir().join(format!("rust-browser-runtime-{}", std::process::id()))
                });
                if let Some(ref resolved) = resolved_launch_secret {
                    let auth_from_env = matches!(resolved.source, LaunchSecretSource::Environment);
                    let notice_path = if auth_from_env {
                        None
                    } else {
                        match write_runtime_launch_secret_file(&runtime_dir, &resolved.secret) {
                            Ok(guard) => {
                                _runtime_secret_file = Some(guard);
                                Some(runtime_auth_file_path(&runtime_dir))
                            }
                            Err(err) => {
                                handles.shutdown();
                                drop(handles);
                                eprintln!(
                                    "Rust-browser loopback auth error: failed to write owner-only bearer token file in '{}': {err}",
                                    runtime_dir.display()
                                );
                                return ExitCode::FAILURE;
                            }
                        }
                    };
                    let startup_notice =
                        format_loopback_auth_stderr_notice(auth_from_env, notice_path.as_deref());
                    eprintln!("{startup_notice}");
                }
                if let Some(ref operator_resolved) = resolved_operator_control_secret {
                    let op_auth_from_env =
                        matches!(operator_resolved.source, LaunchSecretSource::Environment);
                    let op_notice_path = if op_auth_from_env {
                        None
                    } else {
                        match RuntimeLaunchSecretFile::write_operator_control_secret(
                            &runtime_dir,
                            &operator_resolved.secret,
                        ) {
                            Ok(guard) => {
                                let path = guard.path().to_path_buf();
                                _runtime_operator_secret_file = Some(guard);
                                Some(path)
                            }
                            Err(err) => {
                                handles.shutdown();
                                drop(handles);
                                eprintln!(
                                    "Rust-browser operator control auth error: failed to write owner-only operator token file in '{}': {err}",
                                    runtime_dir.display()
                                );
                                return ExitCode::FAILURE;
                            }
                        }
                    };
                    let op_notice = RuntimeLaunchSecretFile::format_operator_control_stderr_notice(
                        op_auth_from_env,
                        op_notice_path.as_deref(),
                    );
                    eprintln!("{op_notice}");
                }
                if let Some(mcp_handle) = handles.mcp_http() {
                    emit_status_line(
                        use_stderr,
                        &format!(
                            "Rust-browser Streamable-HTTP MCP listening on {}",
                            mcp_handle.endpoint_url()
                        ),
                    );
                }
                if let Some(cdp_handle) = handles.cdp() {
                    emit_status_line(
                        use_stderr,
                        &format!(
                            "Rust-browser CDP discovery listening on {}",
                            cdp_handle.version_url()
                        ),
                    );
                }
                Some(handles)
            }
            Err(err) => {
                eprintln!("Rust-browser live transport startup error: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };

    let mut stdio_cfg = default_mcp_stdio_config(options.mcp_framing);
    if let Some(ceiling) = options.transport_trust_ceiling {
        stdio_cfg.max_trust_level = ceiling;
    }

    #[cfg(all(
        feature = "gui-wgpu",
        not(any(target_os = "android", target_os = "ios"))
    ))]
    if config.execution_mode == ExecutionMode::Gui {
        if options.mcp_stdio {
            let stdio_session = Arc::clone(&session);
            if let Err(err) = std::thread::Builder::new()
                .name("rust-browser-mcp-stdio".to_owned())
                .spawn(move || {
                    let stdin = io::stdin();
                    let stdout = io::stdout();
                    match stdio_session.serve_mcp_stdio(stdin.lock(), stdout.lock(), stdio_cfg) {
                        Ok(stats) => {
                            eprintln!(
                                "Rust-browser MCP stdio shutdown | requests={} notifications={} errors={} oversized_rejected={}",
                                stats.requests_handled,
                                stats.notifications_handled,
                                stats.errors_returned,
                                stats.oversized_frames_rejected,
                            );
                        }
                        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => {
                            eprintln!("Rust-browser MCP stdio client disconnected (broken pipe)");
                        }
                        Err(err) => {
                            eprintln!("Rust-browser MCP stdio transport error: {err}");
                        }
                    }
                })
            {
                eprintln!("Rust-browser failed to spawn MCP stdio thread: {err}");
                if let Some(handles) = live_handles {
                    handles.shutdown();
                }
                return ExitCode::FAILURE;
            }
        }

        #[cfg(feature = "updater")]
        let on_boot_ready: Option<Box<dyn FnOnce()>> = {
            let exe_for_cleanup = current_exe;
            let pending_for_check = pending_upgrade_exe;
            Some(Box::new(move || {
                complete_healthy_startup(exe_for_cleanup.as_deref(), pending_for_check.as_deref());
            }))
        };
        #[cfg(not(feature = "updater"))]
        let on_boot_ready: Option<Box<dyn FnOnce()>> = None;

        let _shutdown_forwarder = live_handles
            .as_ref()
            .map(browser_app::LiveTransportHandles::spawn_session_shutdown_forwarder);
        let exit = browser_app::desktop_host::run_desktop_gui_session(
            Arc::clone(&session),
            initial_viewport,
            false,
            on_boot_ready,
        );
        drop(_shutdown_forwarder);
        if let Some(handles) = live_handles {
            handles.shutdown();
            drop(handles);
        }
        return exit;
    }

    #[cfg(feature = "updater")]
    complete_healthy_startup(current_exe.as_deref(), pending_upgrade_exe.as_deref());

    if options.mcp_stdio {
        let stdin = io::stdin();
        let stdout = io::stdout();
        let result = session.serve_mcp_stdio(stdin.lock(), stdout.lock(), stdio_cfg);
        if let Some(handles) = live_handles {
            handles.shutdown();
            drop(handles);
        }
        return match result {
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

    if let Some(handles) = live_handles {
        #[cfg(all(
            feature = "gui-wgpu",
            not(any(target_os = "android", target_os = "ios"))
        ))]
        {
            let attach_trigger = browser_app::desktop_hotswap::HeadlessGuiAttachTrigger::new();
            attach_trigger.register_on_session(&session);
            let outcome =
                handles.wait_until_shutdown_or_attach(|| attach_trigger.take_requested_viewport());
            match outcome {
                browser_app::HeadlessWaitOutcome::AttachGui(attach_viewport) => {
                    browser_app::desktop_hotswap::prepare_session_for_gui_attach(&session);
                    let _shutdown_forwarder = handles.spawn_session_shutdown_forwarder();
                    let exit = browser_app::desktop_host::run_desktop_gui_session(
                        Arc::clone(&session),
                        attach_viewport,
                        false,
                        None,
                    );
                    drop(_shutdown_forwarder);
                    handles.shutdown();
                    drop(handles);
                    return exit;
                }
                browser_app::HeadlessWaitOutcome::Shutdown => {
                    session.set_attach_callback(None);
                    handles.shutdown();
                    drop(handles);
                }
            }
        }
        #[cfg(not(all(
            feature = "gui-wgpu",
            not(any(target_os = "android", target_os = "ios"))
        )))]
        {
            handles.wait_until_shutdown();
            handles.shutdown();
            drop(handles);
        }
    }

    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use browser_app::DEFAULT_DESKTOP_STARTUP_URL;

    use super::*;

    #[test]
    fn cli_options_default_to_gui_without_dry_run() {
        let opts = CliOptions::from_args(Vec::<&str>::new());
        assert_eq!(
            opts,
            Ok(CliOptions {
                mode: ExecutionMode::Gui,
                mode_explicit: false,
                offline: false,
                experimental_pure_rust_tls: false,
                dry_run: false,
                show_help: false,
                show_version: false,
                check_update: false,
                apply_update: false,
                rollback_update: false,
                update_channel: CliUpdateChannel::Stable,
                profile_dir: None,
                mcp_stdio: false,
                mcp_framing: JsonRpcFraming::AutoDetect,
                mcp_http: None,
                remote_debugging_port: None,
                transport_trust_ceiling: None,
                js_worker: false,
                terminal_workdir: None,
            })
        );
    }

    #[test]
    fn cli_options_parse_js_worker_flag_and_reject_transport_conflicts() {
        let parsed = CliOptions::from_args(["--js-worker"]).expect("--js-worker should parse");
        assert!(parsed.js_worker);
        assert!(CLI_USAGE.contains("--js-worker"));
        assert!(CliOptions::from_args(["--js-worker", "--mcp-stdio"]).is_err());
        assert!(CliOptions::from_args(["--js-worker", "--mcp-http", "127.0.0.1:8787"]).is_err());
        assert!(CliOptions::from_args(["--js-worker", "--remote-debugging-port", "9222"]).is_err());
    }

    #[test]
    fn cli_options_parse_rollback_update_flag_and_usage_docs() {
        let parsed =
            CliOptions::from_args(["--rollback-update"]).expect("--rollback-update should parse");
        assert!(parsed.rollback_update);
        assert!(!parsed.apply_update);
        assert!(!parsed.check_update);
        assert!(CLI_USAGE.contains("--rollback-update"));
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
                mode_explicit: true,
                offline: false,
                experimental_pure_rust_tls: false,
                dry_run: false,
                show_help: false,
                show_version: false,
                check_update: false,
                apply_update: false,
                rollback_update: false,
                update_channel: CliUpdateChannel::Stable,
                profile_dir: None,
                mcp_stdio: true,
                mcp_framing: JsonRpcFraming::AutoDetect,
                mcp_http: None,
                remote_debugging_port: None,
                transport_trust_ceiling: None,
                js_worker: false,
                terminal_workdir: None,
            })
        );

        let gui_with_stdio =
            CliOptions::from_args(["--gui", "--mcp-stdio", "--mcp-framing", "ndjson"]);
        assert_eq!(
            gui_with_stdio,
            Ok(CliOptions {
                mode: ExecutionMode::Gui,
                mode_explicit: true,
                offline: false,
                experimental_pure_rust_tls: false,
                dry_run: false,
                show_help: false,
                show_version: false,
                check_update: false,
                apply_update: false,
                rollback_update: false,
                update_channel: CliUpdateChannel::Stable,
                profile_dir: None,
                mcp_stdio: true,
                mcp_framing: JsonRpcFraming::NewlineDelimited,
                mcp_http: None,
                remote_debugging_port: None,
                transport_trust_ceiling: None,
                js_worker: false,
                terminal_workdir: None,
            })
        );

        let equals_syntax =
            CliOptions::from_args(["--mcp-stdio", "--mcp-framing=content-length", "--dry-run"]);
        assert_eq!(
            equals_syntax,
            Ok(CliOptions {
                mode: ExecutionMode::Headless,
                mode_explicit: true,
                offline: false,
                experimental_pure_rust_tls: false,
                dry_run: true,
                show_help: false,
                show_version: false,
                check_update: false,
                apply_update: false,
                rollback_update: false,
                update_channel: CliUpdateChannel::Stable,
                profile_dir: None,
                mcp_stdio: true,
                mcp_framing: JsonRpcFraming::ContentLength,
                mcp_http: None,
                remote_debugging_port: None,
                transport_trust_ceiling: None,
                js_worker: false,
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
                mode_explicit: true,
                offline: false,
                experimental_pure_rust_tls: false,
                dry_run: true,
                show_help: false,
                show_version: false,
                check_update: false,
                apply_update: false,
                rollback_update: false,
                update_channel: CliUpdateChannel::Stable,
                profile_dir: None,
                mcp_stdio: false,
                mcp_framing: JsonRpcFraming::AutoDetect,
                mcp_http: Some("127.0.0.1:8787".parse().expect("valid loopback addr")),
                remote_debugging_port: Some(9222),
                transport_trust_ceiling: None,
                js_worker: false,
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

        // Combining --mcp-stdio with network transports and --gui is supported on the shared
        // BrowserAppSession.
        let combined = CliOptions::from_args([
            "--gui",
            "--mcp-stdio",
            "--mcp-http",
            "127.0.0.1:8787",
            "--remote-debugging-port",
            "9222",
            "--transport-trust-ceiling",
            "user-direct",
        ])
        .expect("combining --gui with all live transports must succeed");
        assert_eq!(combined.mode, ExecutionMode::Gui);
        assert!(combined.mcp_stdio);
        assert_eq!(
            combined.mcp_http,
            Some("127.0.0.1:8787".parse().expect("valid loopback"))
        );
        assert_eq!(combined.remote_debugging_port, Some(9222));
        assert_eq!(
            combined.transport_trust_ceiling,
            Some(TrustLevel::UserDirect)
        );

        // Fail-closed: TrustedSystem ceiling and invalid values must be rejected.
        for bad_ceiling in ["trusted-system", "system", "admin", ""] {
            assert!(
                CliOptions::from_args(["--transport-trust-ceiling", bad_ceiling]).is_err(),
                "must reject --transport-trust-ceiling {bad_ceiling}"
            );
            assert!(
                CliOptions::from_args([&format!("--transport-trust-ceiling={bad_ceiling}")])
                    .is_err(),
                "must reject --transport-trust-ceiling={bad_ceiling}"
            );
        }
        assert!(CliOptions::from_args(["--transport-trust-ceiling"]).is_err());

        assert!(CLI_USAGE.contains("--mcp-http"));
        assert!(CLI_USAGE.contains("--remote-debugging-port"));
        assert!(CLI_USAGE.contains("--transport-trust-ceiling"));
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
        use browser_app::TlsBuildChannel;

        let offline_opts = CliOptions::from_args(["--offline", "--dry-run"])
            .expect("--offline should parse cleanly");
        assert!(offline_opts.offline);
        assert!(!offline_opts.experimental_pure_rust_tls);
        assert!(CLI_USAGE.contains("--offline"));
        assert!(CLI_USAGE.contains("--experimental-pure-rust-tls"));

        let exp_opts = CliOptions::from_args(["--experimental-pure-rust-tls", "--dry-run"])
            .expect("--experimental-pure-rust-tls should parse cleanly");
        assert!(exp_opts.experimental_pure_rust_tls);
        assert!(!exp_opts.offline);

        let conflict_err = CliOptions::from_args(["--offline", "--experimental-pure-rust-tls"])
            .expect_err("--offline and --experimental-pure-rust-tls must conflict");
        assert!(conflict_err.contains("--experimental-pure-rust-tls"));

        let viewport = ViewportSize::new(1440, 900, 1.0);
        let config = BrowserConfig {
            execution_mode: ExecutionMode::Headless,
            ..BrowserConfig::default()
        };

        let offline_app = configure_http_fetcher(
            BrowserApp::new(AppHostTarget::Desktop, config.clone(), viewport),
            true,
            false,
        )
        .expect("--offline should succeed");
        assert!(
            !offline_app.has_http_fetcher(),
            "--offline must keep HttpFetcher detached"
        );
        assert_eq!(
            offline_app.tls_provider_profile(),
            TlsProviderProfile::PureRustOfflineDefault
        );

        // Default startup (no --experimental-pure-rust-tls) stays offline even with `--features net`.
        let default_app = configure_http_fetcher(
            BrowserApp::new(AppHostTarget::Desktop, config.clone(), viewport),
            false,
            false,
        )
        .expect("default startup must stay offline without error");
        assert!(
            !default_app.has_http_fetcher(),
            "default startup must keep HttpFetcher detached even when `net` feature is enabled"
        );
        assert_eq!(
            default_app.tls_provider_profile(),
            TlsProviderProfile::PureRustOfflineDefault
        );

        // Production build rejects --experimental-pure-rust-tls fail-closed.
        let prod_err = configure_http_fetcher(
            BrowserApp::new(AppHostTarget::Desktop, config.clone(), viewport)
                .with_tls_build_channel(TlsBuildChannel::Production),
            false,
            true,
        )
        .err()
        .expect("production build must reject --experimental-pure-rust-tls");
        assert!(prod_err.contains("ADR 0005"));

        // Non-production build with explicit --experimental-pure-rust-tls attaches fetcher iff `net` is compiled.
        let opt_in_res = configure_http_fetcher(
            BrowserApp::new(AppHostTarget::Desktop, config, viewport)
                .with_tls_build_channel(TlsBuildChannel::NonProduction),
            false,
            true,
        );
        #[cfg(feature = "net")]
        {
            let opt_in_app = opt_in_res
                .expect("non-production --experimental-pure-rust-tls should attach fetcher");
            assert!(opt_in_app.has_http_fetcher());
            assert_eq!(
                opt_in_app.tls_provider_profile(),
                TlsProviderProfile::PureRustRustCryptoExperimental
            );
        }
        #[cfg(not(feature = "net"))]
        {
            let err = opt_in_res
                .err()
                .expect("--experimental-pure-rust-tls must fail closed when `net` is disabled");
            assert!(err.contains("without the 'net'"));
        }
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

    #[cfg(feature = "updater")]
    fn setup_pending_upgrade_fixture(tag: &str) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
        let dir = env::temp_dir().join(format!(
            "rust-browser-main-upgrade-lifecycle-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create fixture dir");

        let exe_path = dir.join("browser-app");
        let backup_path = updater::rollback_backup_path(&exe_path);
        let marker_path = updater::pending_upgrade_marker_path(&exe_path);
        std::fs::write(&exe_path, b"new-v0.2.0").expect("write new exe");
        std::fs::write(&backup_path, b"old-v0.1.0").expect("write backup exe");
        let marker = updater::PendingUpgradeMarker {
            new_version: "0.2.0".to_owned(),
            previous_version: "0.1.0".to_owned(),
            boot_attempts: 0,
            migrated_backups: Vec::new(),
        };
        std::fs::write(
            &marker_path,
            serde_json::to_vec_pretty(&marker).expect("serialize marker"),
        )
        .expect("write pending marker");
        (dir, exe_path, backup_path, marker_path)
    }

    #[cfg(feature = "updater")]
    #[test]
    fn dry_run_skips_upgrade_boot_check_and_leaves_marker_untouched() {
        let (dir, exe_path, backup_path, marker_path) = setup_pending_upgrade_fixture("dry-run");
        let profile_dir = dir.join("profile");
        let stale_tmp = dir.join(".rollback-tmp.42.0");
        std::fs::write(&stale_tmp, b"stale").expect("write stale tmp");

        for args in [
            vec!["--headless".to_owned(), "--dry-run".to_owned()],
            vec!["--mcp-stdio".to_owned(), "--dry-run".to_owned()],
            vec![
                "--mcp-http".to_owned(),
                "127.0.0.1:8787".to_owned(),
                "--dry-run".to_owned(),
            ],
        ] {
            let opts = CliOptions::from_args(args).expect("parse dry-run args");
            let code = run_with_options(opts, Some(exe_path.clone()), Some(profile_dir.clone()));
            assert_eq!(code, ExitCode::SUCCESS);

            let marker: updater::PendingUpgradeMarker =
                serde_json::from_slice(&std::fs::read(&marker_path).expect("marker still exists"))
                    .expect("parse marker");
            assert_eq!(
                marker.boot_attempts, 0,
                "--dry-run must not consume boot_attempts"
            );
            assert_eq!(std::fs::read(&exe_path).expect("exe intact"), b"new-v0.2.0");
            assert_eq!(
                std::fs::read(&backup_path).expect("backup intact"),
                b"old-v0.1.0"
            );
            assert!(
                stale_tmp.exists(),
                "--dry-run must not mutate stale temp files"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "updater")]
    #[test]
    fn early_profile_and_config_failures_increment_boot_attempts_and_trigger_next_launch_rollback()
    {
        // 1. Non-boot commands (`--help`, `--version`) must not consume `boot_attempts`.
        let (dir, exe_path, backup_path, marker_path) =
            setup_pending_upgrade_fixture("early-boot-check");
        for flag in ["--help", "--version"] {
            let opts = CliOptions::from_args([flag]).expect("parse non-boot flag");
            assert_eq!(
                run_with_options(opts, Some(exe_path.clone()), None),
                ExitCode::SUCCESS
            );
            let marker: updater::PendingUpgradeMarker =
                serde_json::from_slice(&std::fs::read(&marker_path).expect("marker intact"))
                    .expect("parse marker");
            assert_eq!(
                marker.boot_attempts, 0,
                "{flag} must not consume boot_attempts"
            );
        }

        // 2. Early failure in `resolve_profile_dir` (child under regular file) increments
        //    `boot_attempts` to 1, and the next launch automatically rolls back `<exe>.old`.
        let file_as_profile = dir.join("not-a-directory");
        std::fs::write(&file_as_profile, b"file").expect("write blocker file");
        let nested_under_file = file_as_profile.join("subprofile");
        let bad_profile_opts = CliOptions::from_args([
            "--headless",
            "--profile-dir",
            &nested_under_file.display().to_string(),
        ])
        .expect("parse args");
        assert_eq!(
            run_with_options(bad_profile_opts, Some(exe_path.clone()), None),
            ExitCode::FAILURE
        );
        let marker: updater::PendingUpgradeMarker =
            serde_json::from_slice(&std::fs::read(&marker_path).expect("marker persisted"))
                .expect("parse marker");
        assert_eq!(
            marker.boot_attempts, 1,
            "early resolve_profile_dir failure must leave boot_attempts == 1"
        );
        assert_eq!(
            std::fs::read(&exe_path).expect("new exe still present until recovery boot"),
            b"new-v0.2.0"
        );

        let recovery_opts = CliOptions::from_args(["--headless"]).expect("parse recovery args");
        let valid_profile = dir.join("valid-profile");
        assert_eq!(
            run_with_options(
                recovery_opts,
                Some(exe_path.clone()),
                Some(valid_profile.clone()),
            ),
            ExitCode::FAILURE
        );
        assert_eq!(
            std::fs::read(&exe_path).expect("previous exe restored"),
            b"old-v0.1.0"
        );
        assert!(!marker_path.exists());
        assert!(!backup_path.exists());

        // 3. Early failure in `BrowserConfig::load_or_migrate_file` (malformed `config.toml`)
        //    also increments `boot_attempts` to 1 and triggers automatic rollback on next launch.
        let (dir2, exe2, backup2, marker2) = setup_pending_upgrade_fixture("early-config-fail");
        let broken_profile = dir2.join("broken-config-profile");
        std::fs::create_dir_all(&broken_profile).expect("create broken profile dir");
        std::fs::write(
            broken_profile.join("config.toml"),
            b"this is = [not valid toml",
        )
        .expect("write malformed config");
        let bad_config_opts = CliOptions::from_args([
            "--headless",
            "--profile-dir",
            &broken_profile.display().to_string(),
        ])
        .expect("parse args");
        assert_eq!(
            run_with_options(bad_config_opts, Some(exe2.clone()), None),
            ExitCode::FAILURE
        );
        let parsed2: updater::PendingUpgradeMarker =
            serde_json::from_slice(&std::fs::read(&marker2).expect("marker2 persisted"))
                .expect("parse marker2");
        assert_eq!(parsed2.boot_attempts, 1);

        let recovery2 = CliOptions::from_args(["--headless"]).expect("parse recovery args");
        assert_eq!(
            run_with_options(
                recovery2,
                Some(exe2.clone()),
                Some(dir2.join("valid-profile")),
            ),
            ExitCode::FAILURE
        );
        assert_eq!(
            std::fs::read(&exe2).expect("previous exe2 restored"),
            b"old-v0.1.0"
        );
        assert!(!marker2.exists());
        assert!(!backup2.exists());

        // 4. Subsequent healthy headless launch completes boot check while preserving `<exe>.old`.
        let (dir3, exe3, backup3, marker3) = setup_pending_upgrade_fixture("healthy-complete");
        let stale_tmp = dir3.join(".rollback-tmp.777.0");
        std::fs::write(&stale_tmp, b"stale").expect("write stale tmp");
        let healthy_opts = CliOptions::from_args(["--headless"]).expect("parse healthy args");
        assert_eq!(
            run_with_options(
                healthy_opts,
                Some(exe3.clone()),
                Some(dir3.join("valid-profile")),
            ),
            ExitCode::SUCCESS
        );
        assert!(!marker3.exists(), "pending marker must be cleared");
        assert!(
            backup3.exists(),
            "<exe>.old must remain available for manual --rollback-update"
        );
        assert!(!stale_tmp.exists(), "stale .rollback-tmp.* must be cleaned");

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
        let _ = std::fs::remove_dir_all(&dir3);
    }

    #[cfg(feature = "updater")]
    #[test]
    fn failed_live_transport_startup_leaves_pending_marker_for_next_launch_rollback() {
        let (dir, exe_path, backup_path, marker_path) =
            setup_pending_upgrade_fixture("transport-fail");
        let profile_dir = dir.join("profile");

        // Occupy a loopback TCP port so `start_live_transports` fails to bind.
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let occupied_addr = occupied.local_addr().expect("local addr");

        let transport_opts = CliOptions::from_args(["--mcp-http", &occupied_addr.to_string()])
            .expect("parse transport args");
        assert_eq!(
            run_with_options(
                transport_opts,
                Some(exe_path.clone()),
                Some(profile_dir.clone()),
            ),
            ExitCode::FAILURE
        );

        // Pending marker must still be present with `boot_attempts == 1`.
        let marker: updater::PendingUpgradeMarker = serde_json::from_slice(
            &std::fs::read(&marker_path).expect("pending marker must remain active"),
        )
        .expect("parse marker");
        assert_eq!(marker.boot_attempts, 1);
        assert_eq!(
            std::fs::read(&exe_path).expect("new exe still present until next boot"),
            b"new-v0.2.0"
        );
        assert!(backup_path.exists());

        // Next launch detects `boot_attempts >= 1` and automatically restores `<exe>.old`.
        let recovery_opts = CliOptions::from_args(["--headless"]).expect("parse recovery args");
        assert_eq!(
            run_with_options(
                recovery_opts,
                Some(exe_path.clone()),
                Some(profile_dir.clone()),
            ),
            ExitCode::FAILURE
        );
        assert_eq!(
            std::fs::read(&exe_path).expect("previous exe restored"),
            b"old-v0.1.0"
        );
        assert!(!marker_path.exists());
        assert!(!backup_path.exists());

        drop(occupied);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(all(unix, feature = "persistence"))]
    #[test]
    fn configure_desktop_subsystems_enforces_0700_profile_dir_0600_stores_and_rejects_symlinks() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let root = std::env::temp_dir().join(format!(
            "rust-browser-main-secure-fs-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let profile_dir = root.join("nested").join("profile");

        let config = BrowserConfig::default();
        let viewport = browser_core::ViewportSize::new(1280, 720, 1.0);
        let app = BrowserApp::new(AppHostTarget::Desktop, config.clone(), viewport);
        #[cfg(feature = "desktop-keyring")]
        {
            match configure_desktop_subsystems(app, &config, Some(&profile_dir), true) {
                Ok(wired) => drop(wired),
                Err(err) => {
                    assert!(
                        err.contains("OS keyring"),
                        "unexpected configure_desktop_subsystems error: {err}"
                    );
                }
            }
        }
        #[cfg(not(feature = "desktop-keyring"))]
        {
            let wired = configure_desktop_subsystems(app, &config, Some(&profile_dir), true)
                .expect(
                    "configure_desktop_subsystems should create private profile dir and stores",
                );
            drop(wired);
        }

        let dir_mode = std::fs::symlink_metadata(&profile_dir)
            .expect("stat profile dir")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            dir_mode, 0o700,
            "profile dir must be 0o700, got {dir_mode:o}"
        );

        for store in ["tabs.redb", "audit.redb"] {
            let store_path = profile_dir.join(store);
            let mode = std::fs::symlink_metadata(&store_path)
                .expect("stat store file")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{store} must be 0o600, got {mode:o}");
        }

        let symlink_profile = root.join("symlink-profile");
        symlink(&profile_dir, &symlink_profile).expect("create symlink profile dir");
        let app2 = BrowserApp::new(AppHostTarget::Desktop, config.clone(), viewport);
        assert!(
            configure_desktop_subsystems(app2, &config, Some(&symlink_profile), true).is_err(),
            "symlinked profile directory must be rejected"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn desktop_startup_defaults_to_google_when_online_and_preserves_offline_and_explicit_config() {
        // 1. Fresh online desktop profile defaults to https://www.google.com.
        let mut fresh_online = BrowserConfig::default();
        assert_eq!(fresh_online.default_homepage, "about:blank");
        resolve_desktop_startup_homepage(&mut fresh_online, false, false);
        assert_eq!(fresh_online.default_homepage, DEFAULT_DESKTOP_STARTUP_URL);
        assert_eq!(fresh_online.default_homepage, "https://www.google.com");

        // 2. --offline preserves about:blank so offline startup never attempts network access.
        let mut fresh_offline = BrowserConfig::default();
        resolve_desktop_startup_homepage(&mut fresh_offline, false, true);
        assert_eq!(fresh_offline.default_homepage, "about:blank");

        // 3. Existing config.toml with explicit about:blank is preserved.
        let mut explicit_blank = BrowserConfig::default();
        resolve_desktop_startup_homepage(&mut explicit_blank, true, false);
        assert_eq!(explicit_blank.default_homepage, "about:blank");

        // 4. Existing config.toml with custom URL is preserved.
        let mut explicit_custom = BrowserConfig {
            default_homepage: "https://www.rust-lang.org".to_owned(),
            ..BrowserConfig::default()
        };
        resolve_desktop_startup_homepage(&mut explicit_custom, true, false);
        assert_eq!(
            explicit_custom.default_homepage,
            "https://www.rust-lang.org"
        );
    }
}
