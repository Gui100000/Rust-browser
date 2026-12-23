//! Profile resolution, `BrowserApp` bootstrap, bookmark CLI migration, and
//! startup URL validation for the `browser-app` binary.

#[cfg(feature = "updater")]
use std::path::Path;
use std::path::PathBuf;
use std::process::ExitCode;

use browser_app::{AppHostTarget, BrowserApp, ProfileBootstrapOptions};
use browser_core::{BrowserConfig, TabManager, ViewportSize};

use crate::cli::{self, CliOptions, sanitize_cli_diagnostic_token};
#[cfg(feature = "updater")]
use crate::main_bin::commands::record_migrated_backups;
use crate::profile_bootstrap::{
    apply_cli_terminal_workdir, attach_desktop_keyring, configure_http_fetcher,
    resolve_desktop_startup_homepage, resolve_profile_dir, validate_profile_dir_path,
};

pub(crate) struct InitializedApp {
    pub(crate) app: BrowserApp,
    pub(crate) config: BrowserConfig,
    pub(crate) profile_dir: Option<PathBuf>,
}

pub(crate) fn initialize_browser_app(
    options: &CliOptions,
    current_exe: Option<&PathBuf>,
    default_profile_override: Option<PathBuf>,
    initial_viewport: ViewportSize,
    #[cfg(feature = "updater")] backup_marker_exe: Option<&Path>,
) -> Result<InitializedApp, ExitCode> {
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
            return Err(ExitCode::FAILURE);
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

    let (app, config) = if let Some(ref dir) = profile_dir {
        let bootstrap_opts = ProfileBootstrapOptions {
            strict_lock: explicit_profile,
            require_persistence: explicit_profile,
            execution_mode_override: options.mode_explicit.then_some(options.mode),
            offline: options.offline,
            session_id: "desktop-profile".to_owned(),
            ensure_initial_tab: true,
            apply_desktop_homepage_default: true,
            js_worker_executable: current_exe.cloned(),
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
                if let Some(exe_path) = backup_marker_exe {
                    record_migrated_backups(
                        exe_path,
                        &bootstrap_err.migrated_backups,
                        "Rust-browser warning: failed to record migrated profile backups after keyring notice",
                    );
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
                if let Some(exe_path) = backup_marker_exe {
                    record_migrated_backups(
                        exe_path,
                        &bootstrap_err.migrated_backups,
                        "Rust-browser warning: failed to record migrated profile backups after bootstrap error",
                    );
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
                return Err(ExitCode::FAILURE);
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
            if let Some(exe_path) = backup_marker_exe {
                let single = [(report.config_path.clone(), backup.clone())];
                record_migrated_backups(
                    exe_path,
                    &single,
                    "Rust-browser warning: failed to record migrated config backup in pending-upgrade marker",
                );
            }
        }

        #[cfg(feature = "updater")]
        if let Some(exe_path) = backup_marker_exe {
            record_migrated_backups(
                exe_path,
                &report.store_backups,
                "Rust-browser warning: failed to record migrated profile store backups in pending-upgrade marker",
            );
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
        if let Some(exe_path) = current_exe {
            app = app.with_js_worker_executable(exe_path.clone());
        }
        let app = match attach_desktop_keyring(app) {
            Ok(wired) => wired,
            Err(err) => {
                eprintln!("Rust-browser profile error: {err}");
                return Err(ExitCode::FAILURE);
            }
        };
        (app, config)
    };

    let app = match configure_http_fetcher(app, options.offline, options.experimental_pure_rust_tls)
    {
        Ok(configured) => configured,
        Err(err) => {
            eprintln!("Rust-browser TLS policy error: {err}");
            return Err(ExitCode::FAILURE);
        }
    };
    let app = match apply_cli_terminal_workdir(app, options.terminal_workdir.as_deref()) {
        Ok(configured) => configured,
        Err(err) => {
            eprintln!("Rust-browser CLI error: {err}");
            return Err(ExitCode::FAILURE);
        }
    };

    Ok(InitializedApp {
        app,
        config,
        profile_dir,
    })
}

pub(crate) fn run_bookmark_migration_cli(app: &mut BrowserApp, options: &CliOptions) -> ExitCode {
    match cli::run_cli_bookmark_migration(
        app,
        options.import_bookmarks.as_deref(),
        options.export_bookmarks.as_deref(),
    ) {
        Ok(message) => {
            println!("{message}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Rust-browser bookmark migration error: {err}");
            ExitCode::FAILURE
        }
    }
}

pub(crate) fn apply_cli_startup_urls(
    app: &mut BrowserApp,
    config: &BrowserConfig,
    startup_urls: &[String],
) -> Result<(), String> {
    if startup_urls.is_empty() {
        return Ok(());
    }

    let mut validated_urls = Vec::with_capacity(startup_urls.len());
    for raw_url in startup_urls {
        let validated = config.navigation.validate_url(raw_url).map_err(|err| {
            let safe_url = sanitize_cli_diagnostic_token(raw_url);
            format!("startup URL '{safe_url}' was blocked by navigation policy: {err}")
        })?;
        validated_urls.push(validated.into_inner());
    }

    let existing_tabs = app.tabs().list_tabs();
    let replaceable_tab_id = if existing_tabs.len() == 1 {
        let tab = &existing_tabs[0];
        let is_default_homepage = tab.url == config.default_homepage || tab.url == "about:blank";
        let is_untouched = !app.tabs().can_go_back(tab.id) && !app.tabs().can_go_forward(tab.id);
        (is_default_homepage && is_untouched).then_some(tab.id)
    } else {
        None
    };

    let mut urls = validated_urls.into_iter();
    if let Some(tab_id) = replaceable_tab_id
        && let Some(first_url) = urls.next()
    {
        app.update_tab_url_and_sync(tab_id, first_url)
            .map_err(|err| format!("failed to open startup URL in initial tab: {err}"))?;
    }

    for url in urls {
        app.open_tab_without_engine_sync(url)
            .map_err(|err| format!("failed to open startup URL tab: {err}"))?;
    }

    Ok(())
}
