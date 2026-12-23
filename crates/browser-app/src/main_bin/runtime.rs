//! Live loopback transport startup, desktop GUI launch, MCP stdio serving, and
//! headless-to-GUI hot-swap runtime execution for `browser-app`.

use std::env;
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use browser_app::{
    BrowserApp, BrowserAppSession, LaunchSecretSource, LiveTransportHandles, ResolvedLaunchSecret,
    RuntimeLaunchSecretFile, default_cdp_server_config_with_secret,
    default_mcp_http_config_with_secret, default_mcp_stdio_config,
    format_loopback_auth_stderr_notice, resolve_launch_secret, runtime_auth_file_path,
    write_runtime_launch_secret_file,
};
use browser_core::{BrowserConfig, ExecutionMode, ViewportSize};

use crate::cli::CliOptions;
#[cfg(feature = "updater")]
use crate::main_bin::commands::complete_healthy_startup;
use crate::main_bin::formatting::emit_status_line;

struct ActiveTransports {
    handles: Option<LiveTransportHandles>,
    _runtime_secret_file: Option<RuntimeLaunchSecretFile>,
    _runtime_operator_secret_file: Option<RuntimeLaunchSecretFile>,
}

fn start_network_transports(
    session: &Arc<BrowserAppSession>,
    options: &CliOptions,
    profile_dir: Option<&PathBuf>,
) -> Result<ActiveTransports, ExitCode> {
    let use_stderr = options.mcp_stdio;
    let has_network_transports =
        options.mcp_http.is_some() || options.remote_debugging_port.is_some();

    let resolved_launch_secret = if has_network_transports {
        match resolve_launch_secret() {
            Ok(resolved) => Some(resolved),
            Err(err) => {
                eprintln!("Rust-browser loopback auth error: {err}");
                return Err(ExitCode::FAILURE);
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
                return Err(ExitCode::FAILURE);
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
                    return Err(ExitCode::FAILURE);
                }
            }
        }
        None => None,
    };

    let mut runtime_secret_file: Option<RuntimeLaunchSecretFile> = None;
    let mut runtime_operator_secret_file: Option<RuntimeLaunchSecretFile> = None;
    let live_handles = if mcp_cfg.is_some() || cdp_cfg.is_some() {
        match session.start_live_transports(mcp_cfg, cdp_cfg) {
            Ok(handles) => {
                let runtime_dir = profile_dir.cloned().unwrap_or_else(|| {
                    env::temp_dir().join(format!("rust-browser-runtime-{}", std::process::id()))
                });
                if let Some(ref resolved) = resolved_launch_secret {
                    let auth_from_env = matches!(resolved.source, LaunchSecretSource::Environment);
                    let notice_path = if auth_from_env {
                        None
                    } else {
                        match write_runtime_launch_secret_file(&runtime_dir, &resolved.secret) {
                            Ok(guard) => {
                                runtime_secret_file = Some(guard);
                                Some(runtime_auth_file_path(&runtime_dir))
                            }
                            Err(err) => {
                                handles.shutdown();
                                drop(handles);
                                eprintln!(
                                    "Rust-browser loopback auth error: failed to write owner-only bearer token file in '{}': {err}",
                                    runtime_dir.display()
                                );
                                return Err(ExitCode::FAILURE);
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
                                runtime_operator_secret_file = Some(guard);
                                Some(path)
                            }
                            Err(err) => {
                                handles.shutdown();
                                drop(handles);
                                eprintln!(
                                    "Rust-browser operator control auth error: failed to write owner-only operator token file in '{}': {err}",
                                    runtime_dir.display()
                                );
                                return Err(ExitCode::FAILURE);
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
                return Err(ExitCode::FAILURE);
            }
        }
    } else {
        None
    };

    Ok(ActiveTransports {
        handles: live_handles,
        _runtime_secret_file: runtime_secret_file,
        _runtime_operator_secret_file: runtime_operator_secret_file,
    })
}

pub(crate) fn run_live_session(
    app: BrowserApp,
    config: &BrowserConfig,
    options: &CliOptions,
    profile_dir: Option<&PathBuf>,
    initial_viewport: ViewportSize,
    #[cfg(feature = "updater")] current_exe: Option<PathBuf>,
    #[cfg(feature = "updater")] pending_upgrade_exe: Option<PathBuf>,
) -> ExitCode {
    #[cfg(not(all(
        feature = "gui-wgpu",
        not(any(target_os = "android", target_os = "ios"))
    )))]
    let _ = initial_viewport;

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
    let mut transports = match start_network_transports(&session, options, profile_dir) {
        Ok(active) => active,
        Err(code) => return code,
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
                if let Some(handles) = transports.handles.take() {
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

        let _shutdown_forwarder = transports
            .handles
            .as_ref()
            .map(LiveTransportHandles::spawn_session_shutdown_forwarder);
        let exit = browser_app::desktop_host::run_desktop_gui_session(
            Arc::clone(&session),
            initial_viewport,
            false,
            on_boot_ready,
        );
        drop(_shutdown_forwarder);
        if let Some(handles) = transports.handles.take() {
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
        if let Some(handles) = transports.handles.take() {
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

    if let Some(handles) = transports.handles.take() {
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
